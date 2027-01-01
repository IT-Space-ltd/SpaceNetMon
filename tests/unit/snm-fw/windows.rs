use super::*;

#[test]
fn condition_payload_pointers_survive_storage_growth() {
    let mut storage = ConditionStorage::default();
    storage.push_v4("192.0.2.1".parse().unwrap(), 32);
    for octet in 2..80 {
        storage.push_v4(std::net::Ipv4Addr::new(192, 0, 2, octet), 32);
    }
    storage.push_port_range(
        FWPM_CONDITION_IP_REMOTE_PORT,
        snm_core::PortRange { start: 80, end: 90 },
    );
    for port in 100..180u16 {
        storage.push_port_range(
            FWPM_CONDITION_IP_REMOTE_PORT,
            snm_core::PortRange {
                start: port,
                end: port,
            },
        );
    }
    // Dereferencing the first condition pointers after repeated vector
    // growth must still yield the originally stored payload bytes. This
    // regression test is host-independent because it does not call WFP.
    unsafe {
        let first = storage.conditions[0].conditionValue.Anonymous.v4AddrMask;
        assert_eq!((*first).addr, u32::from_be_bytes([192, 0, 2, 1]));
        let first_range = storage
            .conditions
            .iter()
            .find_map(|condition| {
                (condition.matchType == FWP_MATCH_RANGE)
                    .then_some(condition.conditionValue.Anonymous.rangeValue)
            })
            .unwrap();
        assert_eq!((*first_range).valueLow.Anonymous.uint16, 80);
    }
}
#[test]
fn invalid_hostname_rules_are_rejected_instead_of_dormant() {
    let rule = FirewallRule {
        id: "bad-host".into(),
        enabled: true,
        remote_host: Some("bad host".into()),
        ..Default::default()
    };
    assert!(
        host_addresses(&rule, &snm_core::DnsAnswerSnapshot::new())
            .unwrap_err()
            .contains("destination hostname")
    );
}

#[test]
fn essential_dns_upstreams_expand_to_exact_scoped_rules() {
    let upstream = snm_core::EssentialDnsUpstream {
        address: "192.0.2.53:853".parse().unwrap(),
        protocol: "tcp_udp".into(),
    };
    let rules = essential_dns_upstream_rules(&upstream).unwrap();
    assert_eq!(rules.len(), 2);
    assert!(rules.iter().all(|rule| {
        rule.enabled
            && matches!(rule.action, RuleAction::Allow)
            && matches!(rule.direction, RuleDirection::Outbound)
            && rule.remote_host.as_deref() == Some("192.0.2.53")
            && rule.remote_port == Some(853)
    }));
    assert_eq!(rules[0].protocol.as_deref(), Some("tcp"));
    assert_eq!(rules[1].protocol.as_deref(), Some("udp"));
}
