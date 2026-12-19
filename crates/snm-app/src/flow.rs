use crate::control::ChangeSignal;
use crate::db::Db;
use snm_core::cache::LruCache;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default)]
pub struct FlowRecord {
    pub ts: i64,
    pub exporter: String,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub proto: String,
    pub bytes: u64,
    pub packets: u64,
}

#[derive(Default)]
pub struct FlowCollectorState {
    pub status: String,
    pub datagrams: u64,
    pub records: u64,
    pub parse_errors: u64,
    pub recent: VecDeque<String>,
}

pub type SharedFlowCollectorState = Arc<Mutex<FlowCollectorState>>;

pub fn new_shared_state() -> SharedFlowCollectorState {
    Arc::new(Mutex::new(FlowCollectorState {
        status: "Flow collector disabled".into(),
        ..FlowCollectorState::default()
    }))
}

fn lock_state(state: &SharedFlowCollectorState) -> std::sync::MutexGuard<'_, FlowCollectorState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn set_status(state: &SharedFlowCollectorState, text: impl Into<String>) {
    lock_state(state).status = text.into();
}

pub fn start_flow_collector(
    db: Arc<Db>,
    state: SharedFlowCollectorState,
    control: Arc<ChangeSignal>,
) {
    std::thread::Builder::new()
        .name("spacenetmon-flows".into())
        .spawn(move || flow_worker(db, state, control))
        .ok();
}

fn flow_worker(db: Arc<Db>, state: SharedFlowCollectorState, control: Arc<ChangeSignal>) {
    let mut templates = TemplateCache::default();
    loop {
        let revision = control.revision();
        let enabled = db.get_setting("flow_collector_enabled", "0") == "1";
        let port_text = db.get_setting("flow_collector_port", "2055");
        let port = port_text.trim().parse::<u16>().unwrap_or(2055);
        if !enabled {
            set_status(&state, "Flow collector disabled");
            control.wait_for_change(revision, None);
            continue;
        }

        let socket = match UdpSocket::bind(("0.0.0.0", port)) {
            Ok(socket) => socket,
            Err(error) => {
                set_status(
                    &state,
                    format!("Flow collector cannot bind UDP port {port}: {error}"),
                );
                control.wait_for_change(revision, Some(Duration::from_secs(4)));
                continue;
            }
        };
        let _ = socket.set_read_timeout(Some(Duration::from_secs(1)));
        set_status(
            &state,
            format!("Flow collector listening on UDP port {port} (NetFlow v5/v9 and IPFIX)"),
        );

        let mut last_config_check = Instant::now() - Duration::from_secs(2);
        loop {
            if last_config_check.elapsed() >= Duration::from_secs(1) {
                if db.get_setting("flow_collector_enabled", "0") != "1"
                    || db
                        .get_setting("flow_collector_port", "2055")
                        .trim()
                        .parse::<u16>()
                        .unwrap_or(2055)
                        != port
                {
                    break;
                }
                last_config_check = Instant::now();
            }
            let mut buffer = [0u8; 9000];
            match socket.recv_from(&mut buffer) {
                Ok((len, peer)) => {
                    let parsed = parse_flow_datagram(&buffer[..len], peer.ip(), &mut templates);
                    let mut guard = lock_state(&state);
                    guard.datagrams = guard.datagrams.saturating_add(1);
                    match parsed {
                        Ok(records) if !records.is_empty() => {
                            guard.records = guard.records.saturating_add(records.len() as u64);
                            for record in records.iter().rev().take(3) {
                                if guard.recent.len() >= 8 {
                                    guard.recent.pop_front();
                                }
                                guard.recent.push_back(format!(
                                    "{}:{} → {}:{} {} {} · {}",
                                    record.src_ip,
                                    record.src_port,
                                    record.dst_ip,
                                    record.dst_port,
                                    record.proto,
                                    format_bytes(record.bytes),
                                    record.exporter
                                ));
                            }
                            drop(guard);
                            db.record_flow_records(&records);
                        }
                        Ok(_) => {}
                        Err(error) => {
                            guard.parse_errors = guard.parse_errors.saturating_add(1);
                            guard.status =
                                format!("Listening on UDP {port}; last parse note: {error}");
                        }
                    }
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut => {}
                Err(error) => {
                    set_status(
                        &state,
                        format!("Flow collector socket error on UDP {port}: {error}"),
                    );
                    break;
                }
            }
        }
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / 1024.0 / 1024.0)
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Clone, Debug)]
struct TemplateField {
    field_type: u16,
    length: usize,
}

type TemplateKey = (IpAddr, u32, u16);

const FLOW_TEMPLATE_ENTRIES: usize = 1024;

struct TemplateCache {
    templates: LruCache<TemplateKey, Vec<TemplateField>>,
}

impl Default for TemplateCache {
    fn default() -> Self {
        Self {
            templates: LruCache::new(FLOW_TEMPLATE_ENTRIES),
        }
    }
}

fn parse_flow_datagram(
    data: &[u8],
    exporter: IpAddr,
    templates: &mut TemplateCache,
) -> Result<Vec<FlowRecord>, String> {
    if data.len() < 2 {
        return Err("datagram too short".into());
    }
    match u16::from_be_bytes([data[0], data[1]]) {
        5 => parse_netflow_v5(data, exporter),
        9 => parse_netflow_v9(data, exporter, templates),
        10 => parse_ipfix(data, exporter, templates),
        version => Err(format!("unsupported flow version {version}")),
    }
}

fn parse_netflow_v5(data: &[u8], exporter: IpAddr) -> Result<Vec<FlowRecord>, String> {
    if data.len() < 24 {
        return Err("NetFlow v5 header too short".into());
    }
    let count = u16::from_be_bytes([data[2], data[3]]) as usize;
    let unix_secs = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as i64;
    if data.len() < 24 + count * 48 {
        return Err(format!(
            "truncated NetFlow v5 packet ({count} records expected)"
        ));
    }
    let mut records = Vec::with_capacity(count);
    for index in 0..count {
        let pos = 24 + index * 48;
        let src = Ipv4Addr::new(data[pos], data[pos + 1], data[pos + 2], data[pos + 3]);
        let dst = Ipv4Addr::new(data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]);
        let packets = u32::from_be_bytes([
            data[pos + 16],
            data[pos + 17],
            data[pos + 18],
            data[pos + 19],
        ]) as u64;
        let bytes = u32::from_be_bytes([
            data[pos + 20],
            data[pos + 21],
            data[pos + 22],
            data[pos + 23],
        ]) as u64;
        let src_port = u16::from_be_bytes([data[pos + 32], data[pos + 33]]);
        let dst_port = u16::from_be_bytes([data[pos + 34], data[pos + 35]]);
        let proto = protocol_name(data[pos + 38]);
        records.push(FlowRecord {
            ts: unix_secs,
            exporter: exporter.to_string(),
            src_ip: src.to_string(),
            src_port,
            dst_ip: dst.to_string(),
            dst_port,
            proto,
            bytes,
            packets,
        });
    }
    Ok(records)
}

fn parse_netflow_v9(
    data: &[u8],
    exporter: IpAddr,
    templates: &mut TemplateCache,
) -> Result<Vec<FlowRecord>, String> {
    if data.len() < 20 {
        return Err("NetFlow v9 header too short".into());
    }
    let export_time = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as i64;
    let source_id = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
    parse_template_flowsets(data, 20, export_time, exporter, source_id, templates, 0)
}

fn parse_ipfix(
    data: &[u8],
    exporter: IpAddr,
    templates: &mut TemplateCache,
) -> Result<Vec<FlowRecord>, String> {
    if data.len() < 16 {
        return Err("IPFIX header too short".into());
    }
    let message_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if message_len < 16 || message_len > data.len() {
        return Err("truncated IPFIX message".into());
    }
    let export_time = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as i64;
    let source_id = u32::from_be_bytes([data[12], data[13], data[14], data[15]]);
    parse_template_flowsets(
        &data[..message_len],
        16,
        export_time,
        exporter,
        source_id,
        templates,
        2,
    )
}

fn parse_template_flowsets(
    data: &[u8],
    mut pos: usize,
    export_time: i64,
    exporter: IpAddr,
    source_id: u32,
    templates: &mut TemplateCache,
    template_set_id: u16,
) -> Result<Vec<FlowRecord>, String> {
    let mut records = Vec::new();
    while pos + 4 <= data.len() {
        let set_id = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let set_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        if set_len < 4 || pos + set_len > data.len() {
            break;
        }
        let end = pos + set_len;
        if set_id == template_set_id {
            let mut cursor = pos + 4;
            while cursor + 4 <= end {
                let template_id = u16::from_be_bytes([data[cursor], data[cursor + 1]]);
                let field_count = u16::from_be_bytes([data[cursor + 2], data[cursor + 3]]) as usize;
                cursor += 4;
                if template_id < 256 || cursor + field_count * 4 > end {
                    break;
                }
                let mut fields = Vec::with_capacity(field_count);
                for _ in 0..field_count {
                    let raw_type = u16::from_be_bytes([data[cursor], data[cursor + 1]]);
                    let length = u16::from_be_bytes([data[cursor + 2], data[cursor + 3]]) as usize;
                    cursor += 4;
                    if raw_type & 0x8000 != 0 && template_set_id == 2 {
                        // IPFIX enterprise-specific fields carry an additional enterprise number.
                        // Preserve the field length so record alignment remains correct even though
                        // the enterprise semantics are unknown to the decoder.
                        if cursor + 4 > end {
                            break;
                        }
                        cursor += 4;
                    }
                    fields.push(TemplateField {
                        field_type: raw_type & 0x7fff,
                        length,
                    });
                }
                templates
                    .templates
                    .insert((exporter, source_id, template_id), fields);
            }
        } else if set_id > 255
            && let Some(template) = templates
                .templates
                .get_cloned(&(exporter, source_id, set_id))
        {
            let record_len = template.iter().map(|field| field.length).sum::<usize>();
            if record_len > 0 {
                let mut cursor = pos + 4;
                while cursor + record_len <= end {
                    if let Some(record) = decode_template_record(
                        &data[cursor..cursor + record_len],
                        &template,
                        export_time,
                        exporter,
                    ) {
                        records.push(record);
                    }
                    cursor += record_len;
                }
            }
        }
        pos = end;
    }
    Ok(records)
}

fn decode_template_record(
    data: &[u8],
    fields: &[TemplateField],
    export_time: i64,
    exporter: IpAddr,
) -> Option<FlowRecord> {
    let mut record = FlowRecord {
        ts: export_time,
        exporter: exporter.to_string(),
        ..FlowRecord::default()
    };
    let mut pos = 0usize;
    let mut src_v4: Option<Ipv4Addr> = None;
    let mut dst_v4: Option<Ipv4Addr> = None;
    let mut src_v6: Option<Ipv6Addr> = None;
    let mut dst_v6: Option<Ipv6Addr> = None;
    let mut proto_number = 0u8;
    for field in fields {
        if pos + field.length > data.len() {
            return None;
        }
        let value = &data[pos..pos + field.length];
        match field.field_type {
            1 => record.bytes = integer_bytes(value),
            2 => record.packets = integer_bytes(value),
            4 => proto_number = value.first().copied().unwrap_or(0),
            7 => record.src_port = integer_bytes(value) as u16,
            8 if value.len() == 4 => {
                src_v4 = Some(Ipv4Addr::new(value[0], value[1], value[2], value[3]))
            }
            11 => record.dst_port = integer_bytes(value) as u16,
            12 if value.len() == 4 => {
                dst_v4 = Some(Ipv4Addr::new(value[0], value[1], value[2], value[3]))
            }
            27 if value.len() == 16 => {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(value);
                src_v6 = Some(Ipv6Addr::from(bytes));
            }
            28 if value.len() == 16 => {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(value);
                dst_v6 = Some(Ipv6Addr::from(bytes));
            }
            _ => {}
        }
        pos += field.length;
    }
    record.src_ip = src_v4
        .map(|ip| ip.to_string())
        .or_else(|| src_v6.map(|ip| ip.to_string()))
        .unwrap_or_default();
    record.dst_ip = dst_v4
        .map(|ip| ip.to_string())
        .or_else(|| dst_v6.map(|ip| ip.to_string()))
        .unwrap_or_default();
    record.proto = protocol_name(proto_number);
    if record.src_ip.is_empty() || record.dst_ip.is_empty() || record.bytes == 0 {
        None
    } else {
        Some(record)
    }
}

fn integer_bytes(value: &[u8]) -> u64 {
    value
        .iter()
        .take(8)
        .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte))
}

fn protocol_name(proto: u8) -> String {
    match proto {
        1 => "ICMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        41 => "IPv6".into(),
        47 => "GRE".into(),
        50 => "ESP".into(),
        58 => "ICMPv6".into(),
        other => format!("IP{other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_cache_evicts_lru_entries_at_hard_cap() {
        let mut cache = TemplateCache::default();
        let exporter = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        for index in 0..FLOW_TEMPLATE_ENTRIES + 2 {
            cache.templates.insert(
                (exporter, 1, index as u16),
                vec![TemplateField {
                    field_type: 1,
                    length: 4,
                }],
            );
        }
        assert_eq!(cache.templates.len(), FLOW_TEMPLATE_ENTRIES);
        assert!(cache.templates.peek(&(exporter, 1, 0)).is_none());
        assert!(cache.templates.peek(&(exporter, 1, 1)).is_none());
        assert!(cache.templates.peek(&(exporter, 1, 2)).is_some());
    }

    #[test]
    fn parses_netflow_v5_record() {
        let mut packet = vec![0u8; 24 + 48];
        packet[0..2].copy_from_slice(&5u16.to_be_bytes());
        packet[2..4].copy_from_slice(&1u16.to_be_bytes());
        packet[8..12].copy_from_slice(&1_700_000_000u32.to_be_bytes());
        let pos = 24;
        packet[pos..pos + 4].copy_from_slice(&[192, 168, 1, 10]);
        packet[pos + 4..pos + 8].copy_from_slice(&[1, 1, 1, 1]);
        packet[pos + 16..pos + 20].copy_from_slice(&12u32.to_be_bytes());
        packet[pos + 20..pos + 24].copy_from_slice(&4096u32.to_be_bytes());
        packet[pos + 32..pos + 34].copy_from_slice(&52000u16.to_be_bytes());
        packet[pos + 34..pos + 36].copy_from_slice(&443u16.to_be_bytes());
        packet[pos + 38] = 6;
        let records =
            parse_netflow_v5(&packet, IpAddr::from([192, 168, 1, 1])).expect("netflow v5");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].src_port, 52000);
        assert_eq!(records[0].bytes, 4096);
        assert_eq!(records[0].proto, "TCP");
    }

    #[test]
    fn parses_netflow_v9_template_and_data() {
        let mut packet = Vec::new();
        packet.extend_from_slice(&9u16.to_be_bytes());
        packet.extend_from_slice(&2u16.to_be_bytes());
        packet.extend_from_slice(&1000u32.to_be_bytes());
        packet.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        packet.extend_from_slice(&1u32.to_be_bytes());
        packet.extend_from_slice(&7u32.to_be_bytes());

        let template_pos = packet.len();
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&256u16.to_be_bytes());
        packet.extend_from_slice(&7u16.to_be_bytes());
        for (field, len) in [
            (1u16, 4u16),
            (2, 4),
            (4, 1),
            (7, 2),
            (8, 4),
            (11, 2),
            (12, 4),
        ] {
            packet.extend_from_slice(&field.to_be_bytes());
            packet.extend_from_slice(&len.to_be_bytes());
        }
        let template_len = (packet.len() - template_pos) as u16;
        packet[template_pos + 2..template_pos + 4].copy_from_slice(&template_len.to_be_bytes());

        let data_pos = packet.len();
        packet.extend_from_slice(&256u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&4096u32.to_be_bytes());
        packet.extend_from_slice(&12u32.to_be_bytes());
        packet.push(17);
        packet.extend_from_slice(&53000u16.to_be_bytes());
        packet.extend_from_slice(&[192, 168, 1, 10]);
        packet.extend_from_slice(&53u16.to_be_bytes());
        packet.extend_from_slice(&[8, 8, 8, 8]);
        let data_len = (packet.len() - data_pos) as u16;
        packet[data_pos + 2..data_pos + 4].copy_from_slice(&data_len.to_be_bytes());

        let mut cache = TemplateCache::default();
        let records = parse_netflow_v9(&packet, IpAddr::from([192, 168, 1, 1]), &mut cache)
            .expect("netflow v9");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].proto, "UDP");
        assert_eq!(records[0].dst_port, 53);
        assert_eq!(records[0].bytes, 4096);
    }

    #[test]
    fn parses_ipfix_template_and_data() {
        let mut packet = Vec::new();
        packet.extend_from_slice(&10u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        packet.extend_from_slice(&1u32.to_be_bytes());
        packet.extend_from_slice(&7u32.to_be_bytes());

        let template_pos = packet.len();
        packet.extend_from_slice(&2u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&256u16.to_be_bytes());
        packet.extend_from_slice(&7u16.to_be_bytes());
        for (field, len) in [
            (1u16, 4u16),
            (2, 4),
            (4, 1),
            (7, 2),
            (8, 4),
            (11, 2),
            (12, 4),
        ] {
            packet.extend_from_slice(&field.to_be_bytes());
            packet.extend_from_slice(&len.to_be_bytes());
        }
        let template_len = (packet.len() - template_pos) as u16;
        packet[template_pos + 2..template_pos + 4].copy_from_slice(&template_len.to_be_bytes());

        let data_pos = packet.len();
        packet.extend_from_slice(&256u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&4096u32.to_be_bytes());
        packet.extend_from_slice(&12u32.to_be_bytes());
        packet.push(6);
        packet.extend_from_slice(&52000u16.to_be_bytes());
        packet.extend_from_slice(&[192, 168, 1, 10]);
        packet.extend_from_slice(&443u16.to_be_bytes());
        packet.extend_from_slice(&[1, 1, 1, 1]);
        let data_len = (packet.len() - data_pos) as u16;
        packet[data_pos + 2..data_pos + 4].copy_from_slice(&data_len.to_be_bytes());
        let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());

        let mut cache = TemplateCache::default();
        let records =
            parse_ipfix(&packet, IpAddr::from([192, 168, 1, 1]), &mut cache).expect("ipfix");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].src_ip, "192.168.1.10");
        assert_eq!(records[0].dst_ip, "1.1.1.1");
        assert_eq!(records[0].bytes, 4096);
    }
}
