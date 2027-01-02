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
    let records = parse_netflow_v5(&packet, IpAddr::from([192, 168, 1, 1])).expect("netflow v5");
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
    let records =
        parse_netflow_v9(&packet, IpAddr::from([192, 168, 1, 1]), &mut cache).expect("netflow v9");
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
    let records = parse_ipfix(&packet, IpAddr::from([192, 168, 1, 1]), &mut cache).expect("ipfix");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].src_ip, "192.168.1.10");
    assert_eq!(records[0].dst_ip, "1.1.1.1");
    assert_eq!(records[0].bytes, 4096);
}
