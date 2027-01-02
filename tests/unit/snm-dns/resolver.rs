use super::*;
use snm_core::filter::{DomainFilterRule, DomainPatternKind, FilterRuleAction, FilterRuleOrigin};

/// Test-facing wrapper: production paths carry the client's socket address
/// so a `QueryClient` can be resolved lazily at record time.
fn process_query_packet(
    packet: &[u8],
    runtime: &FilterRuntime,
    config: &DnsResolverConfig,
) -> Option<Vec<u8>> {
    process_query_packet_client(packet, runtime, config, None)
}

fn test_message() -> Message {
    Message::new(0, MessageType::Query, hickory_proto::op::OpCode::Query)
}

trait MessageCompat {
    fn set_id(&mut self, id: u16) -> &mut Self;
    fn set_message_type(&mut self, message_type: MessageType) -> &mut Self;
    fn set_recursion_desired(&mut self, value: bool) -> &mut Self;
    fn set_recursion_available(&mut self, value: bool) -> &mut Self;
    fn set_response_code(&mut self, code: ResponseCode) -> &mut Self;
    fn id(&self) -> u16;
    fn response_code(&self) -> ResponseCode;
    fn answers(&self) -> &[Record];
    fn queries(&self) -> &[hickory_proto::op::Query];
}

impl MessageCompat for Message {
    fn set_id(&mut self, id: u16) -> &mut Self {
        self.metadata.id = id;
        self
    }
    fn set_message_type(&mut self, message_type: MessageType) -> &mut Self {
        self.metadata.message_type = message_type;
        self
    }
    fn set_recursion_desired(&mut self, value: bool) -> &mut Self {
        self.metadata.recursion_desired = value;
        self
    }
    fn set_recursion_available(&mut self, value: bool) -> &mut Self {
        self.metadata.recursion_available = value;
        self
    }
    fn set_response_code(&mut self, code: ResponseCode) -> &mut Self {
        self.metadata.response_code = code;
        self
    }
    fn id(&self) -> u16 {
        self.metadata.id
    }
    fn response_code(&self) -> ResponseCode {
        self.metadata.response_code
    }
    fn answers(&self) -> &[Record] {
        &self.answers
    }
    fn queries(&self) -> &[hickory_proto::op::Query] {
        &self.queries
    }
}

trait RecordCompat {
    fn data(&self) -> &RData;
}

impl RecordCompat for Record {
    fn data(&self) -> &RData {
        &self.data
    }
}

fn runtime_with_bad_test() -> FilterRuntime {
    let rules = vec![DomainFilterRule {
        name: "bad.test".into(),
        kind: DomainPatternKind::DomainSuffix,
        action: FilterRuleAction::Block,
        origin: FilterRuleOrigin::Subscription,
        list_id: 1,
        line: 1,
    }];
    FilterRuntime::new(CompiledDomainIndex::compile(&rules))
}

#[test]
fn blocked_a_query_gets_zero_address_response() {
    let mut request = test_message();
    request.set_id(42).set_recursion_desired(true);
    let name = hickory_proto::rr::Name::from_ascii("bad.test.").unwrap();
    request.add_query(hickory_proto::op::Query::query(name, RecordType::A));
    let packet = request.to_vec().unwrap();
    let response = process_query_packet(
        &packet,
        &runtime_with_bad_test(),
        &DnsResolverConfig::default(),
    )
    .unwrap();
    let response = Message::from_vec(&response).unwrap();
    assert_eq!(response.id(), 42);
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert_eq!(response.queries().len(), 1);
    assert_eq!(response.answers().len(), 1);
    assert!(matches!(response.answers()[0].data(), RData::A(ip) if ip.0 == Ipv4Addr::UNSPECIFIED));
}

#[test]
fn nxdomain_mode_is_selectable() {
    let mut request = test_message();
    request.set_id(7);
    let name = hickory_proto::rr::Name::from_ascii("bad.test.").unwrap();
    request.add_query(hickory_proto::op::Query::query(name, RecordType::A));
    let config = DnsResolverConfig {
        blocked_answer: BlockedAnswer::Nxdomain,
        ..Default::default()
    };
    let response = process_query_packet(
        &request.to_vec().unwrap(),
        &runtime_with_bad_test(),
        &config,
    )
    .unwrap();
    let response = Message::from_vec(&response).unwrap();
    assert_eq!(response.response_code(), ResponseCode::NXDomain);
}

fn runtime_with_threat_test() -> FilterRuntime {
    let rules = vec![DomainFilterRule {
        name: "evil.test".into(),
        kind: DomainPatternKind::DomainSuffix,
        action: FilterRuleAction::Block,
        origin: FilterRuleOrigin::ThreatIntel,
        list_id: u32::MAX,
        line: 1,
    }];
    let runtime = FilterRuntime::default();
    runtime.replace_threat_index(CompiledDomainIndex::compile(&rules));
    runtime
}

#[test]
fn threat_domains_block_even_when_adblock_filtering_is_disabled() {
    let runtime = runtime_with_threat_test();
    runtime.set_filtering_enabled(false);
    let response = process_query_packet(
        &query_packet(17, "sub.evil.test.", RecordType::A),
        &runtime,
        &DnsResolverConfig::default(),
    )
    .unwrap();
    let response = Message::from_vec(&response).unwrap();
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert!(matches!(response.answers()[0].data(), RData::A(ip) if ip.0 == Ipv4Addr::UNSPECIFIED));
    assert_eq!(runtime.stats().blocked_total, 1);
    assert_eq!(
        runtime.stats().recent_queries[0].matched_pattern.as_deref(),
        Some("evil.test")
    );
}

#[test]
fn personal_allow_is_an_explicit_exception_to_threat_domains() {
    let runtime = runtime_with_threat_test();
    let personal = vec![DomainFilterRule {
        name: "evil.test".into(),
        kind: DomainPatternKind::DomainSuffix,
        action: FilterRuleAction::Allow,
        origin: FilterRuleOrigin::Personal,
        list_id: 0,
        line: 1,
    }];
    runtime.replace_index(CompiledDomainIndex::compile(&personal));
    assert!(matches!(
        runtime.protection_decision_normalized("sub.evil.test"),
        DomainDecision::Allow(_)
    ));
}

#[test]
fn subscription_allow_does_not_override_threat_domains() {
    let runtime = runtime_with_threat_test();
    let subscription = vec![DomainFilterRule {
        name: "evil.test".into(),
        kind: DomainPatternKind::DomainSuffix,
        action: FilterRuleAction::Allow,
        origin: FilterRuleOrigin::Subscription,
        list_id: 2,
        line: 1,
    }];
    runtime.replace_index(CompiledDomainIndex::compile(&subscription));
    let decision = runtime.protection_decision_normalized("sub.evil.test");
    assert!(
        matches!(decision, DomainDecision::Block(matched) if matched.origin == FilterRuleOrigin::ThreatIntel)
    );
}

fn runtime_with_doh_bypass_test() -> FilterRuntime {
    let rules = vec![DomainFilterRule {
        name: "doh-public.test".into(),
        kind: DomainPatternKind::DomainSuffix,
        action: FilterRuleAction::Block,
        origin: FilterRuleOrigin::DnsBypass,
        list_id: u32::MAX - 1,
        line: 1,
    }];
    let runtime = FilterRuntime::default();
    runtime.replace_doh_bypass_index(CompiledDomainIndex::compile(&rules));
    runtime
}

#[test]
fn doh_bypass_domains_block_and_report_dns_bypass_origin() {
    let runtime = runtime_with_doh_bypass_test();
    let decision = runtime.protection_decision_normalized("sub.doh-public.test");
    assert!(
        matches!(decision, DomainDecision::Block(matched) if matched.origin == FilterRuleOrigin::DnsBypass)
    );
    // The resolver-side block works even while adblock filtering is
    // paused; it follows the opt-in daemon index, not the adblock switch.
    runtime.set_filtering_enabled(false);
    assert!(matches!(
        runtime.protection_decision_normalized("sub.doh-public.test"),
        DomainDecision::Block(_)
    ));
}

#[test]
fn personal_allow_is_an_explicit_exception_to_doh_bypass_domains() {
    let runtime = runtime_with_doh_bypass_test();
    let personal = vec![DomainFilterRule {
        name: "doh-public.test".into(),
        kind: DomainPatternKind::DomainSuffix,
        action: FilterRuleAction::Allow,
        origin: FilterRuleOrigin::Personal,
        list_id: 0,
        line: 1,
    }];
    runtime.replace_index(CompiledDomainIndex::compile(&personal));
    assert!(matches!(
        runtime.protection_decision_normalized("sub.doh-public.test"),
        DomainDecision::Allow(_)
    ));
}

#[test]
fn safety_and_subscription_allows_do_not_override_doh_bypass_domains() {
    let runtime = runtime_with_doh_bypass_test();
    for origin in [FilterRuleOrigin::Safety, FilterRuleOrigin::Subscription] {
        let rules = vec![DomainFilterRule {
            name: "doh-public.test".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Allow,
            origin,
            list_id: 2,
            line: 1,
        }];
        runtime.replace_index(CompiledDomainIndex::compile(&rules));
        let decision = runtime.protection_decision_normalized("sub.doh-public.test");
        let still_blocked = matches!(
            &decision,
            DomainDecision::Block(matched)
                if matched.origin == FilterRuleOrigin::DnsBypass
        );
        assert!(
            still_blocked,
            "{origin:?} allow must not weaken DNS-bypass DoH blocks: {decision:?}"
        );
    }
}

#[test]
fn clearing_doh_bypass_index_restores_normal_decisions() {
    let runtime = runtime_with_doh_bypass_test();
    runtime.replace_doh_bypass_index(CompiledDomainIndex::default());
    assert!(matches!(
        runtime.protection_decision_normalized("sub.doh-public.test"),
        DomainDecision::Forward
    ));
}

#[test]
fn authenticated_answer_observations_are_canonicalized_and_bounded() {
    let runtime = FilterRuntime::default();
    runtime.record_authenticated_answer(
        "WWW.Example.COM.",
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
        Duration::from_secs(60),
    );
    runtime.record_authenticated_answer(
        "192.0.2.21",
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 21)),
        Duration::from_secs(60),
    );
    runtime.record_authenticated_answer(
        "zero-ttl.example",
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 22)),
        Duration::ZERO,
    );
    let (_, snapshot) = runtime.dns_answer_snapshot();
    assert_eq!(
        snapshot.get("www.example.com"),
        Some(&vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20))])
    );
    assert!(!snapshot.contains_key("192.0.2.21"));
    assert!(!snapshot.contains_key("zero-ttl.example"));
}

#[test]
fn threat_cname_target_is_checked_in_upstream_response() {
    let runtime = runtime_with_threat_test();
    let mut request = test_message();
    request.set_id(23);
    let query_name = hickory_proto::rr::Name::from_ascii("allowed.test.").unwrap();
    request.add_query(hickory_proto::op::Query::query(
        query_name.clone(),
        RecordType::A,
    ));
    let mut upstream = test_message();
    upstream
        .set_id(23)
        .set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::NoError)
        .add_query(hickory_proto::op::Query::query(
            query_name.clone(),
            RecordType::A,
        ));
    upstream.add_answer(Record::from_rdata(
        query_name,
        30,
        RData::CNAME(hickory_proto::rr::rdata::CNAME(
            hickory_proto::rr::Name::from_ascii("cdn.evil.test.").unwrap(),
        )),
    ));
    let filtered = cname_filtered_response(
        &upstream.to_vec().unwrap(),
        &request,
        &runtime,
        &DnsResolverConfig::default(),
    )
    .expect("threat CNAME should be blocked");
    assert_eq!(filtered.1, "evil.test");
    assert_eq!(filtered.2, u32::MAX);
}

#[test]
fn answer_cache_evicts_least_recently_used_name_at_hard_cap() {
    let mut cache = DnsAnswerCache::default();
    let expires = now_unix_ms() + 60_000;
    let observations = (0..MAX_DNS_ANSWER_NAMES)
        .map(|index| {
            (
                format!("name-{index}.example.test"),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, (index % 250) as u8)),
                expires,
            )
        })
        .collect::<Vec<_>>();
    cache.record_batch(&observations);
    assert_eq!(cache.entries.len(), MAX_DNS_ANSWER_NAMES);

    // Refresh the first name, then insert one new name. Exactly the oldest
    // untouched entry (name-1) must leave the cache; the rest must remain.
    cache.record_batch(&[observations[0].clone()]);
    cache.record_batch(&[(
        "new.example.test".to_string(),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 251)),
        expires,
    )]);
    assert_eq!(cache.entries.len(), MAX_DNS_ANSWER_NAMES);
    assert!(
        cache
            .entries
            .peek(&"name-0.example.test".to_string())
            .is_some()
    );
    assert!(
        cache
            .entries
            .peek(&"name-1.example.test".to_string())
            .is_none()
    );
    assert!(
        cache
            .entries
            .peek(&"new.example.test".to_string())
            .is_some()
    );
}

#[test]
fn answer_cache_ttl_pruning_removes_expired_entries_without_clearing_live_ones() {
    let mut cache = DnsAnswerCache::default();
    let now = now_unix_ms();
    cache.entries.insert(
        "expired.example.test".to_string(),
        BTreeMap::from([(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), now)]),
    );
    cache.entries.insert(
        "live.example.test".to_string(),
        BTreeMap::from([(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), now + 60_000)]),
    );
    assert!(cache.prune_expired(now));
    assert!(
        cache
            .entries
            .peek(&"expired.example.test".to_string())
            .is_none()
    );
    assert!(
        cache
            .entries
            .peek(&"live.example.test".to_string())
            .is_some()
    );
}

#[test]
fn dns_answer_addresses_have_per_name_incremental_cap() {
    let mut cache = DnsAnswerCache::default();
    let expires = now_unix_ms() + 60_000;
    for index in 0..MAX_DNS_ADDRESSES_PER_NAME + 2 {
        assert!(cache.record_batch(&[(
            "many.example.test".into(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, index as u8)),
            expires,
        )]));
    }
    let (_, snapshot) = cache.snapshot();
    let addresses = snapshot
        .get("many.example.test")
        .expect("capped answer entry");
    assert_eq!(addresses.len(), MAX_DNS_ADDRESSES_PER_NAME);
    assert!(!addresses.contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0))));
    assert!(!addresses.contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
    assert!(addresses.contains(&IpAddr::V4(Ipv4Addr::new(
        192,
        0,
        2,
        (MAX_DNS_ADDRESSES_PER_NAME + 1) as u8
    ))));
}

#[test]
fn successful_answers_feed_the_firewall_correlation_snapshot() {
    let query_name = hickory_proto::rr::Name::from_ascii("www.example.test.").unwrap();
    let mut response = test_message();
    response
        .set_id(1)
        .set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::NoError);
    response.add_answer(Record::from_rdata(
        query_name,
        30,
        RData::A(A::new(192, 0, 2, 10)),
    ));
    let runtime = FilterRuntime::default();
    record_response_answers(
        &response.to_vec().unwrap(),
        "www.example.test",
        RecordType::A,
        &runtime,
    );
    let (revision, snapshot) = runtime.dns_answer_snapshot();
    assert!(revision > 0);
    assert_eq!(
        snapshot.get("www.example.test"),
        Some(&vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))])
    );
}

#[test]
fn answer_observer_fires_only_when_the_snapshot_changes() {
    let runtime = FilterRuntime::default();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::new(AtomicBool::new(false));
    runtime.set_answer_observer({
        let calls = Arc::clone(&calls);
        let observed = Arc::clone(&observed);
        // Observers must not strongly capture the runtime: the runtime
        // owns the observer, so a strong capture is an Arc cycle that
        // leaks the whole FilterRuntime. Mirror the daemon and reach the
        // answer cache through a Weak.
        let cache = Arc::downgrade(&runtime.answer_cache);
        Arc::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            // The cache is already updated (and not locked by the
            // notifier) when the observer runs on the recording thread.
            let Some(cache) = cache.upgrade() else {
                return;
            };
            let Ok(mut cache) = cache.lock() else {
                return;
            };
            let (_, snapshot) = cache.snapshot();
            if snapshot.contains_key("sync.example.test") {
                observed.store(true, Ordering::SeqCst);
            }
        })
    });
    runtime.record_authenticated_answer(
        "sync.example.test",
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30)),
        Duration::from_secs(60),
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(observed.load(Ordering::SeqCst));
    // Rejected observations (IP literals, zero lifetimes) never change
    // the snapshot and must not trigger a firewall reapply.
    runtime.record_authenticated_answer(
        "192.0.2.31",
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 31)),
        Duration::from_secs(60),
    );
    runtime.record_authenticated_answer(
        "sync.example.test",
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 32)),
        Duration::ZERO,
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn negative_answers_evict_correlations_immediately() {
    let runtime = FilterRuntime::default();
    let calls = Arc::new(AtomicUsize::new(0));
    runtime.set_answer_observer({
        let calls = Arc::clone(&calls);
        Arc::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
        })
    });
    let query_name = hickory_proto::rr::Name::from_ascii("moved.example.test.").unwrap();
    let mut positive = test_message();
    positive
        .set_id(1)
        .set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::NoError);
    positive.add_answer(Record::from_rdata(
        query_name.clone(),
        300,
        RData::A(A::new(192, 0, 2, 40)),
    ));
    positive.add_answer(Record::from_rdata(
        query_name.clone(),
        300,
        RData::AAAA(AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x40)),
    ));
    record_response_answers(
        &positive.to_vec().unwrap(),
        "moved.example.test",
        RecordType::A,
        &runtime,
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let (_, snapshot) = runtime.dns_answer_snapshot();
    assert_eq!(snapshot["moved.example.test"].len(), 2);

    // A NODATA answer to an AAAA query drops only the IPv6 correlation.
    let mut nodata = test_message();
    nodata
        .set_id(2)
        .set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::NoError);
    record_response_answers(
        &nodata.to_vec().unwrap(),
        "moved.example.test",
        RecordType::AAAA,
        &runtime,
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let (_, snapshot) = runtime.dns_answer_snapshot();
    assert_eq!(
        snapshot["moved.example.test"],
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40))]
    );

    // A NODATA answer to a TXT query says nothing about addresses and
    // must not evict; neither may a transient SERVFAIL.
    let mut txt = test_message();
    txt.set_id(3)
        .set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::NoError);
    record_response_answers(
        &txt.to_vec().unwrap(),
        "moved.example.test",
        RecordType::TXT,
        &runtime,
    );
    let mut servfail = test_message();
    servfail
        .set_id(4)
        .set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::ServFail);
    record_response_answers(
        &servfail.to_vec().unwrap(),
        "moved.example.test",
        RecordType::A,
        &runtime,
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let (_, snapshot) = runtime.dns_answer_snapshot();
    assert_eq!(snapshot["moved.example.test"].len(), 1);

    // NXDOMAIN removes the whole entry so a deleted name stops matching
    // hostname rules before its original TTL elapses.
    let mut nxdomain = test_message();
    nxdomain
        .set_id(5)
        .set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::NXDomain);
    record_response_answers(
        &nxdomain.to_vec().unwrap(),
        "moved.example.test",
        RecordType::A,
        &runtime,
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let (_, snapshot) = runtime.dns_answer_snapshot();
    assert!(!snapshot.contains_key("moved.example.test"));
}

#[test]
fn fixed_buffer_normalization_lowercases_without_allocation() {
    let name = hickory_proto::rr::Name::from_ascii("WWW.Example.TEST.").unwrap();
    let mut buf = [0u8; 254];
    assert_eq!(
        normalized_name_into(&name, &mut buf),
        Some("www.example.test")
    );
}

#[test]
fn query_log_respects_blocked_only_mode() {
    let runtime = runtime_with_bad_test();
    let mut request = test_message();
    let name = hickory_proto::rr::Name::from_ascii("bad.test.").unwrap();
    request.add_query(hickory_proto::op::Query::query(name, RecordType::A));
    let packet = request.to_vec().unwrap();
    let _ = process_query_packet(&packet, &runtime, &DnsResolverConfig::default());
    let stats = runtime.stats();
    assert_eq!(stats.blocked_total, 1);
    assert_eq!(stats.recent_queries.len(), 1);
}
fn unused_tcp_udp_port() -> u16 {
    for _ in 0..32 {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = udp.local_addr().unwrap().port();
        if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
    panic!("no loopback port available for both TCP and UDP")
}

fn query_packet(id: u16, name: &str, ty: RecordType) -> Vec<u8> {
    let mut request = test_message();
    request.set_id(id).set_recursion_desired(true);
    let name = hickory_proto::rr::Name::from_ascii(name).unwrap();
    request.add_query(hickory_proto::op::Query::query(name, ty));
    request.to_vec().unwrap()
}

#[test]
fn udp_resolver_serves_blocked_query_on_loopback() {
    let port = unused_tcp_udp_port();
    let runtime = runtime_with_bad_test();
    let config = DnsResolverConfig {
        listen_port: port,
        ..Default::default()
    };
    let handle = start_resolver(config, runtime).unwrap();
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    client
        .send_to(
            &query_packet(99, "bad.test.", RecordType::A),
            (Ipv4Addr::LOCALHOST, port),
        )
        .unwrap();
    let mut buf = [0u8; 2048];
    let (len, _) = client.recv_from(&mut buf).unwrap();
    let response = Message::from_vec(&buf[..len]).unwrap();
    assert_eq!(response.id(), 99);
    assert_eq!(response.answers().len(), 1);
    handle.shutdown();
}

#[test]
fn cname_target_is_checked_in_upstream_response() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let (len, peer) = upstream.recv_from(&mut buf).unwrap();
        let request = Message::from_vec(&buf[..len]).unwrap();
        let query = request.queries()[0].clone();
        let mut response = test_message();
        response
            .set_id(request.id())
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NoError)
            .add_query(query.clone());
        response.add_answer(Record::from_rdata(
            query.name().clone(),
            30,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(
                hickory_proto::rr::Name::from_ascii("bad.test.").unwrap(),
            )),
        ));
        upstream.send_to(&response.to_vec().unwrap(), peer).unwrap();
    });

    let port = unused_tcp_udp_port();
    let runtime = runtime_with_bad_test();
    let config = DnsResolverConfig {
        listen_port: port,
        upstreams: vec![upstream_addr],
        upstream_timeout_ms: 5_000,
        ..Default::default()
    };
    let handle = start_resolver(config, runtime).unwrap();
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    client
        .send_to(
            &query_packet(100, "allowed.test.", RecordType::A),
            (Ipv4Addr::LOCALHOST, port),
        )
        .unwrap();
    let mut buf = [0u8; 2048];
    let (len, _) = client.recv_from(&mut buf).unwrap();
    let response = Message::from_vec(&buf[..len]).unwrap();
    assert_eq!(response.id(), 100);
    assert_eq!(response.answers().len(), 1);
    assert!(matches!(response.answers()[0].data(), RData::A(_)));
    handle.shutdown();
}
fn spawn_plain_upstream() -> (SocketAddr, JoinHandle<bool>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = socket.local_addr().unwrap();
    let handle = thread::spawn(move || {
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut buf = [0u8; 2048];
        let Ok((len, peer)) = socket.recv_from(&mut buf) else {
            return false;
        };
        let request = Message::from_vec(&buf[..len]).unwrap();
        let mut response = test_message();
        response
            .set_id(request.id())
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NoError)
            .set_recursion_available(true);
        for query in request.queries() {
            response.add_query(query.clone());
        }
        if let Some(query) = request.queries().first() {
            response.add_answer(Record::from_rdata(
                query.name().clone(),
                30,
                RData::A(A::new(93, 184, 216, 34)),
            ));
        }
        socket.send_to(&response.to_vec().unwrap(), peer).unwrap();
        true
    });
    (address, handle)
}

fn encrypted_test_config(
    plain_upstream: SocketAddr,
    allow_plain_fallback: bool,
) -> DnsResolverConfig {
    let mut config = DnsResolverConfig {
        upstreams: vec![plain_upstream],
        upstream_timeout_ms: 5_000,
        ..Default::default()
    };
    config.encrypted_dns.enabled = true;
    config.encrypted_dns.allow_plain_fallback = allow_plain_fallback;
    config.encrypted_dns.failover_timeout_ms = 250;
    config.encrypted_dns.servers = vec![snm_core::EncryptedDnsServer {
        name: "unreachable test resolver".into(),
        server_name: "dns.test".into(),
        address: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
        path: "/dns-query".into(),
    }];
    config
}

#[test]
fn filtering_can_be_disabled_while_resolver_stays_active_for_encrypted_dns() {
    let (plain_addr, plain_handle) = spawn_plain_upstream();
    let runtime = runtime_with_bad_test();
    runtime.set_filtering_enabled(false);
    let config = DnsResolverConfig {
        upstreams: vec![plain_addr],
        upstream_timeout_ms: 5_000,
        ..Default::default()
    };
    let packet = query_packet(204, "bad.test.", RecordType::A);
    let response = process_query_packet(&packet, &runtime, &config).unwrap();
    let response = Message::from_vec(&response).unwrap();
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert!(plain_handle.join().unwrap());
    assert_eq!(runtime.stats().blocked_total, 0);
}

#[test]
fn encrypted_failure_does_not_fall_back_to_plaintext_by_default() {
    let (plain_addr, plain_handle) = spawn_plain_upstream();
    let config = encrypted_test_config(plain_addr, false);
    let packet = query_packet(201, "allowed.test.", RecordType::A);
    let response = process_query_packet(&packet, &runtime_with_bad_test(), &config).unwrap();
    let response = Message::from_vec(&response).unwrap();
    assert_eq!(response.response_code(), ResponseCode::ServFail);
    assert!(!plain_handle.join().unwrap());
}

#[test]
fn explicit_plaintext_fallback_is_used_after_encrypted_failure() {
    let (plain_addr, plain_handle) = spawn_plain_upstream();
    let config = encrypted_test_config(plain_addr, true);
    let packet = query_packet(202, "allowed.test.", RecordType::A);
    let response = process_query_packet(&packet, &runtime_with_bad_test(), &config).unwrap();
    let response = Message::from_vec(&response).unwrap();
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert!(plain_handle.join().unwrap());
}

#[test]
fn encrypted_dns_exceptions_use_plaintext_without_counting_as_fallback() {
    let (plain_addr, plain_handle) = spawn_plain_upstream();
    let mut config = encrypted_test_config(plain_addr, false);
    config.encrypted_dns.exceptions = vec!["allowed.test".into()];
    let runtime = runtime_with_bad_test();
    let packet = query_packet(203, "www.allowed.test.", RecordType::A);
    let response = process_query_packet(&packet, &runtime, &config).unwrap();
    let response = Message::from_vec(&response).unwrap();
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert!(plain_handle.join().unwrap());
    assert_eq!(runtime.encrypted_status().plain_fallback_total, 0);
}

#[test]
fn local_exceptions_prefer_discovered_network_dns_over_static_fallback() {
    let (static_addr, static_handle) = spawn_plain_upstream();
    let (network_addr, network_handle) = spawn_plain_upstream();
    let mut config = encrypted_test_config(static_addr, false);
    config.network_upstreams = vec![network_addr];
    config.encrypted_dns.exceptions = vec!["allowed.test".into()];
    let packet = query_packet(206, "printer.allowed.test.", RecordType::A);
    let response = process_query_packet(&packet, &runtime_with_bad_test(), &config).unwrap();
    let response = Message::from_vec(&response).unwrap();
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert!(network_handle.join().unwrap());
    assert!(!static_handle.join().unwrap());
}

#[test]
fn captive_portal_mode_temporarily_uses_plaintext_network_dns() {
    let (plain_addr, plain_handle) = spawn_plain_upstream();
    let mut config = encrypted_test_config(plain_addr, false);
    config.encrypted_dns.captive_portal_until_unix_ms = now_unix_ms() + 60_000;
    let runtime = runtime_with_bad_test();
    let packet = query_packet(205, "portal-captive.test.", RecordType::A);
    let response = process_query_packet(&packet, &runtime, &config).unwrap();
    let response = Message::from_vec(&response).unwrap();
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert!(plain_handle.join().unwrap());
    assert_eq!(runtime.encrypted_status().plain_fallback_total, 0);
}

#[test]
fn manual_encrypted_test_uses_explicit_plaintext_fallback_and_reports_it() {
    let (plain_addr, plain_handle) = spawn_plain_upstream();
    let config = encrypted_test_config(plain_addr, true);
    let runtime = FilterRuntime::default();
    let message = test_encrypted_dns_path(&config, &runtime).unwrap();
    assert!(
        message.contains("explicit plaintext fallback"),
        "unexpected test message: {message}"
    );
    assert!(message.contains("resolver configuration unchanged"));
    assert!(plain_handle.join().unwrap());
    let status = runtime.encrypted_status();
    assert_eq!(status.encrypted_failures_total, 1);
    assert_eq!(status.plain_fallback_total, 1);
    assert!(!status.last_error.is_empty());
}

#[test]
fn manual_encrypted_test_does_not_fall_back_unless_explicitly_enabled() {
    let (plain_addr, plain_handle) = spawn_plain_upstream();
    let config = encrypted_test_config(plain_addr, false);
    let runtime = FilterRuntime::default();
    let error = test_encrypted_dns_path(&config, &runtime).unwrap_err();
    assert!(
        error.contains("unreachable test resolver"),
        "unexpected error: {error}"
    );
    assert!(!plain_handle.join().unwrap());
    let status = runtime.encrypted_status();
    assert_eq!(status.encrypted_failures_total, 1);
    assert_eq!(status.plain_fallback_total, 0);
}

#[test]
fn manual_encrypted_test_captive_portal_skips_the_network_probe() {
    let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let probe_addr = probe.local_addr().unwrap();
    let mut config = encrypted_test_config(probe_addr, true);
    config.encrypted_dns.captive_portal_until_unix_ms = now_unix_ms() + 60_000;
    let runtime = FilterRuntime::default();
    let message = test_encrypted_dns_path(&config, &runtime).unwrap();
    assert!(
        message.contains("test not run") && message.contains("captive-portal mode"),
        "unexpected captive-portal message: {message}"
    );
    probe
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let mut buf = [0u8; 512];
    let error = probe.recv_from(&mut buf).unwrap_err();
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    assert_eq!(runtime.encrypted_status().encrypted_failures_total, 0);
}

#[test]
fn manual_encrypted_test_exception_skips_the_network_probe() {
    let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let probe_addr = probe.local_addr().unwrap();
    let mut config = encrypted_test_config(probe_addr, true);
    config.encrypted_dns.exceptions = vec!["example.com".into()];
    let runtime = FilterRuntime::default();
    let message = test_encrypted_dns_path(&config, &runtime).unwrap();
    assert!(
        message.contains("test not run") && message.contains("plaintext exception"),
        "unexpected exception message: {message}"
    );
    probe
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let mut buf = [0u8; 512];
    let error = probe.recv_from(&mut buf).unwrap_err();
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
}

#[cfg(target_os = "linux")]
const PROC_SOCKET_FIXTURE_ENV: &str = "SNM_DNS_PROC_SOCKET_FIXTURE";

#[cfg(target_os = "linux")]
struct ProcSocketFixture {
    child: std::process::Child,
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
}

#[cfg(target_os = "linux")]
impl ProcSocketFixture {
    fn spawn() -> Self {
        use std::io::{BufRead, BufReader};

        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "resolver::tests::udp_client_socket_resolves_fixture_pid",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(PROC_SOCKET_FIXTURE_ENV, "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().expect("fixture stdout piped");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let (udp_port, tcp_port) = loop {
            line.clear();
            if reader.read_line(&mut line).unwrap() == 0 {
                let _ = child.kill();
                let _ = child.wait();
                panic!("socket fixture exited before reporting readiness");
            }
            let tokens = line.split_whitespace().collect::<Vec<_>>();
            if let Some(index) = tokens
                .iter()
                .position(|token| *token == "SNM_DNS_SOCKET_FIXTURE")
            {
                let udp = tokens[index + 1].parse::<u16>().unwrap();
                let tcp = tokens[index + 2].parse::<u16>().unwrap();
                break (udp, tcp);
            }
        };
        Self {
            child,
            udp_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, udp_port)),
            tcp_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, tcp_port)),
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for ProcSocketFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(target_os = "linux")]
fn proc_socket_fixture_child_main() -> ! {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_accepted, _peer) = listener.accept().unwrap();
    println!(
        "SNM_DNS_SOCKET_FIXTURE {} {}",
        udp.local_addr().unwrap().port(),
        client.local_addr().unwrap().port()
    );
    use std::io::{Read as _, Write as _};
    std::io::stdout().flush().unwrap();
    let mut stdin = std::io::stdin();
    let mut byte = [0u8; 1];
    loop {
        match stdin.read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    std::process::exit(0);
}

/// Linux loopback query attribution: a bound client socket's inode maps
/// back to its owning pid through `/proc/net` + `/proc/*/fd`. The fixture
/// is a quiet child process: scanning this test process itself is not a
/// deterministic assertion because the parallel harness constantly opens
/// and closes fds while `/proc` is being read.
#[cfg(target_os = "linux")]
#[test]
fn udp_client_socket_resolves_fixture_pid() {
    if std::env::var_os(PROC_SOCKET_FIXTURE_ENV).is_some() {
        proc_socket_fixture_child_main();
    }
    let fixture = ProcSocketFixture::spawn();
    assert_eq!(
        proc_socket_address(fixture.udp_addr),
        format!("0100007F:{:04X}", fixture.udp_addr.port())
    );
    assert_eq!(
        proc_socket_pid(fixture.udp_addr, true),
        Some(fixture.child.id())
    );
}

#[cfg(target_os = "linux")]
#[test]
fn tcp_client_socket_resolves_fixture_pid() {
    let fixture = ProcSocketFixture::spawn();
    assert_eq!(
        proc_socket_pid(fixture.tcp_addr, false),
        Some(fixture.child.id())
    );
}

/// Client identity resolves only when a query log entry is recorded:
/// `BlockedOnly` resolves for blocked results but skips the `/proc` scan
/// entirely for forwarded ones, and `Off` never records.
#[test]
fn client_identity_resolves_only_for_logged_queries() {
    let runtime = FilterRuntime::default();
    #[cfg(target_os = "linux")]
    let fixture = ProcSocketFixture::spawn();
    #[cfg(target_os = "linux")]
    let peer = fixture.udp_addr;
    #[cfg(not(target_os = "linux"))]
    let peer = {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap()
    };
    runtime.record_query(
        QueryLogMode::BlockedOnly,
        "example.com",
        RecordType::A,
        "forwarded",
        None,
        Some((peer, true)),
    );
    assert!(runtime.stats.lock().unwrap().recent_queries.is_empty());
    runtime.record_query(
        QueryLogMode::BlockedOnly,
        "example.com",
        RecordType::A,
        "blocked",
        None,
        Some((peer, true)),
    );
    let entry = runtime
        .stats
        .lock()
        .unwrap()
        .recent_queries
        .back()
        .cloned()
        .expect("blocked query recorded");
    assert_eq!(entry.client_addr, Some(peer));
    #[cfg(target_os = "linux")]
    assert_eq!(entry.client_pid, Some(fixture.child.id()));
    #[cfg(not(target_os = "linux"))]
    assert!(entry.client_pid.is_none());
}

/// `/proc/<pid>/exe` resolves this test process to a real executable path.
#[cfg(target_os = "linux")]
#[test]
fn client_exe_path_reads_proc_exe() {
    let exe = client_exe_path(std::process::id()).expect("own exe path");
    assert!(!exe.is_empty());
    assert_eq!(client_exe_path(u32::MAX), None);
}

#[test]
#[ignore = "release-build PF11 performance measurement"]
fn pf11_release_performance_dns_runtime_workload() {
    let mut input = String::new();
    for i in 0..20_000u32 {
        input.push_str(&format!("d{i}.example{i}.com\n"));
    }
    let parsed = snm_core::filter::parse_filter_list(
        &input,
        1,
        snm_core::filter::FilterRuleOrigin::Subscription,
    );
    let runtime = FilterRuntime::new(CompiledDomainIndex::compile(&parsed.domain_rules));
    let queries = (0..50_000u32)
        .map(|i| {
            if i.is_multiple_of(2) {
                format!("www.d{}.example{}.com", i % 20_000, i % 20_000)
            } else {
                format!("www.unknown{}.example", i)
            }
        })
        .collect::<Vec<_>>();

    let verdict_started = Instant::now();
    let mut blocked = 0usize;
    for name in &queries {
        if runtime.protection_verdict_normalized(name).is_blocked() {
            blocked += 1;
        }
    }
    let verdict_elapsed = verdict_started.elapsed();

    let query_objects = (0..1_024u32)
        .map(|i| {
            hickory_proto::rr::Name::from_ascii(format!("www.d{}.example{}.com.", i, i))
                .expect("synthetic DNS name")
        })
        .collect::<Vec<_>>();
    let normalize_iterations = 50_000usize;
    let normalize_started = Instant::now();
    let mut normalized_checksum = 0u64;
    for index in 0..normalize_iterations {
        let mut name_buf = [0u8; 254];
        let name = &query_objects[index % query_objects.len()];
        if let Some(normalized) = normalized_name_into(std::hint::black_box(name), &mut name_buf) {
            let bytes = std::hint::black_box(normalized.as_bytes());
            normalized_checksum = normalized_checksum
                .rotate_left(1)
                .wrapping_add(bytes.len() as u64)
                .wrapping_add(u64::from(*bytes.first().unwrap_or(&0)))
                .wrapping_add(u64::from(*bytes.last().unwrap_or(&0)));
        }
    }
    let normalize_elapsed = normalize_started.elapsed();
    assert_ne!(normalized_checksum, 0);

    let expiry = now_unix_ms() + 300_000;
    let batches = (0..128u32)
        .map(|batch| {
            (0..32u32)
                .map(|index| {
                    let unique = batch * 32 + index;
                    (
                        format!("cache{unique}.example.com"),
                        IpAddr::V4(Ipv4Addr::new(
                            192,
                            0,
                            (unique / 250) as u8,
                            (unique % 250 + 1) as u8,
                        )),
                        expiry,
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let cache_rounds = 2_048usize;
    let cache_started = Instant::now();
    let mut changed_batches = 0usize;
    let mut revision_checksum = 0u64;
    for round in 0..cache_rounds {
        let batch = &batches[round % batches.len()];
        let mut cache = runtime.answer_cache.lock().expect("answer cache lock");
        if cache.record_batch(batch) {
            changed_batches += 1;
        }
        if round.is_multiple_of(32) {
            revision_checksum = revision_checksum.wrapping_add(cache.revision());
        }
    }
    let snapshot_size = {
        let mut cache = runtime.answer_cache.lock().expect("answer cache lock");
        cache.snapshot().1.len()
    };
    let cache_elapsed = cache_started.elapsed();

    assert!(blocked > 0);
    assert!(changed_batches > 0);
    assert!(snapshot_size > 0);
    eprintln!(
        "pf11-benchmark workload=dns-runtime verdict_iterations={} verdict_total_ms={:.3} verdict_mean_ns={:.3} normalize_iterations={} normalize_total_ms={:.3} normalize_mean_ns={:.3} normalize_checksum={} cache_rounds={} cache_total_ms={:.3} cache_mean_us={:.3} blocked={} snapshot_names={} revision_checksum={}",
        queries.len(),
        verdict_elapsed.as_secs_f64() * 1000.0,
        verdict_elapsed.as_secs_f64() * 1_000_000_000.0 / queries.len() as f64,
        normalize_iterations,
        normalize_elapsed.as_secs_f64() * 1000.0,
        normalize_elapsed.as_secs_f64() * 1_000_000_000.0 / normalize_iterations as f64,
        normalized_checksum,
        cache_rounds,
        cache_elapsed.as_secs_f64() * 1000.0,
        cache_elapsed.as_secs_f64() * 1_000_000.0 / cache_rounds as f64,
        blocked,
        snapshot_size,
        revision_checksum
    );
}

#[test]
fn runtime_control_and_statistics_methods_update_real_state() {
    let runtime = FilterRuntime::default();
    runtime.set_dns_bypass_upstream_mark(0x5344_4e53);
    assert_eq!(runtime.dns_bypass_upstream_mark(), 0x5344_4e53);
    let paused_until = now_unix_ms() + 10_000;
    runtime.pause_until(paused_until);
    assert_eq!(runtime.paused_until(), paused_until);
    assert!(!runtime.filtering_active());
    assert!(matches!(
        runtime.protection_decision_normalized_with_adblock_active("www.example.test", false),
        DomainDecision::Forward
    ));

    runtime.record_encrypted_success(
        "test resolver",
        "dns.test",
        snm_core::EncryptedDnsProtocol::Tls,
        12,
    );
    let status = runtime.encrypted_status();
    assert!(status.active);
    assert_eq!(status.last_server, "test resolver");
    assert_eq!(status.last_protocol, "tls");
    assert_eq!(status.last_latency_ms, 12);
    assert_eq!(status.encrypted_queries_total, 1);

    runtime.record_overload_drop();
    assert_eq!(runtime.stats().dropped_overload_total, 1);
    runtime.reset_stats();
    assert_eq!(runtime.stats().dropped_overload_total, 0);
    let revision = runtime.dns_answer_revision();
    assert_eq!(revision, runtime.dns_answer_revision());
}

fn poison_rwlock_for_test<T>(lock: &RwLock<T>) {
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = lock.write().unwrap();
        panic!("intentional test poisoning");
    }));
    assert!(panicked.is_err());
}

#[test]
fn poisoned_rule_index_locks_fail_closed_to_empty_indexes() {
    let runtime = runtime_with_bad_test();
    poison_rwlock_for_test(&runtime.index);
    assert!(matches!(
        runtime.index().verdict_normalized("bad.test"),
        DomainVerdict::Forward
    ));
    poison_rwlock_for_test(&runtime.threat_index);
    assert!(matches!(
        runtime.threat_index().verdict_normalized("evil.test"),
        DomainVerdict::Forward
    ));
    poison_rwlock_for_test(&runtime.doh_bypass_index);
    assert!(matches!(
        runtime.doh_bypass_index().verdict_normalized("doh.test"),
        DomainVerdict::Forward
    ));
}

#[test]
fn resolver_config_validation_rejects_recursive_and_incomplete_upstreams() {
    let config = DnsResolverConfig {
        listen_port: 5353,
        ..Default::default()
    };
    validate_resolver_config(&config).unwrap();

    let empty = DnsResolverConfig {
        listen_port: 5353,
        upstreams: Vec::new(),
        ..Default::default()
    };
    assert!(
        validate_resolver_config(&empty)
            .unwrap_err()
            .contains("at least one upstream")
    );

    let recursive = DnsResolverConfig {
        listen_port: 5353,
        upstreams: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 5353))],
        ..Default::default()
    };
    assert!(
        validate_resolver_config(&recursive)
            .unwrap_err()
            .contains("recursively point")
    );

    let mut encrypted_empty = config.clone();
    encrypted_empty.encrypted_dns.enabled = true;
    encrypted_empty.encrypted_dns.servers.clear();
    assert!(
        validate_resolver_config(&encrypted_empty)
            .unwrap_err()
            .contains("no encrypted resolver")
    );

    let mut encrypted_name = config;
    encrypted_name.encrypted_dns.enabled = true;
    encrypted_name.encrypted_dns.servers[0].server_name.clear();
    assert!(
        validate_resolver_config(&encrypted_name)
            .unwrap_err()
            .contains("empty TLS name")
    );
}

#[cfg(unix)]
#[test]
fn lan_interface_assignment_validation_rejects_invalid_ip_before_scanning() {
    let config = snm_core::LanDnsConfig {
        enabled: true,
        interface: "snm0".into(),
        listen_address: "not-an-ip".into(),
        allowed_subnets: vec!["192.0.2.0/24".into()],
    };
    let error = validate_lan_interface_assignment(&config).unwrap_err();
    assert!(error.contains("listen address is invalid"), "{error}");
}

#[cfg(target_os = "linux")]
#[test]
fn loopback_interface_assignment_is_detected_from_real_interface_state() {
    let config = snm_core::LanDnsConfig {
        enabled: true,
        interface: "lo".into(),
        listen_address: "127.0.0.1".into(),
        allowed_subnets: vec!["192.0.2.0/24".into()],
    };
    validate_lan_interface_assignment(&config).unwrap();
}

#[test]
fn lan_validation_failure_is_reported_without_binding_a_broader_listener() {
    let port = unused_tcp_udp_port();
    let mut config = DnsResolverConfig {
        listen_port: port,
        upstreams: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 9))],
        ..Default::default()
    };
    config.lan_dns = snm_core::LanDnsConfig {
        enabled: true,
        interface: "snmcov02missing0".into(),
        listen_address: "192.0.2.1".into(),
        allowed_subnets: vec!["192.0.2.0/24".into()],
    };
    let handle = start_resolver(config, FilterRuntime::default()).unwrap();
    assert!(handle.lan_bound_addresses.is_empty());
    let error = handle.lan_dns_error.as_deref().unwrap_or_default();
    assert!(error.contains("LAN DNS is inactive"), "{error}");
    handle.shutdown();
}

fn test_lan_client_filter(subnet: &str) -> snm_core::LanDnsClientFilter {
    snm_core::LanDnsConfig {
        enabled: true,
        interface: "snm0".into(),
        listen_address: "192.0.2.1".into(),
        allowed_subnets: vec![subnet.into()],
    }
    .client_filter()
    .unwrap()
}

#[test]
fn udp_worker_drops_clients_outside_the_lan_acl() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = socket.local_addr().unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let worker = spawn_udp_worker(
        socket,
        DnsResolverConfig::default(),
        FilterRuntime::default(),
        Arc::clone(&shutdown),
        Arc::clone(&in_flight),
        Some(test_lan_client_filter("192.0.2.0/24")),
    )
    .unwrap();
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    client
        .send_to(&query_packet(77, "bad.test.", RecordType::A), address)
        .unwrap();
    let mut buf = [0u8; 512];
    let error = client.recv_from(&mut buf).unwrap_err();
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    shutdown.store(true, Ordering::SeqCst);
    worker.join().unwrap();
}

#[test]
fn tcp_worker_drops_clients_outside_the_lan_acl() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let worker = spawn_tcp_worker(
        listener,
        DnsResolverConfig::default(),
        FilterRuntime::default(),
        Arc::clone(&shutdown),
        Arc::clone(&in_flight),
        Some(test_lan_client_filter("192.0.2.0/24")),
    )
    .unwrap();
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            result => panic!("ACL-dropped TCP client did not close cleanly: {result:?}"),
        }
    }
    shutdown.store(true, Ordering::SeqCst);
    worker.join().unwrap();
}

fn spawn_tcp_dns_upstream() -> (SocketAddr, JoinHandle<bool>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return false;
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).is_err() {
            return false;
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut packet = vec![0u8; len];
        if stream.read_exact(&mut packet).is_err() {
            return false;
        }
        let request = Message::from_vec(&packet).unwrap();
        let mut response = test_message();
        response
            .set_id(request.id())
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NoError);
        for query in request.queries() {
            response.add_query(query.clone());
        }
        if let Some(query) = request.queries().first() {
            response.add_answer(Record::from_rdata(
                query.name().clone(),
                30,
                RData::A(A::new(93, 184, 216, 34)),
            ));
        }
        let packet = response.to_vec().unwrap();
        let len = (packet.len() as u16).to_be_bytes();
        stream.write_all(&len).is_ok() && stream.write_all(&packet).is_ok()
    });
    (address, handle)
}

#[test]
fn forward_tcp_upstream_roundtrips_a_length_prefixed_dns_message() {
    let (address, server) = spawn_tcp_dns_upstream();
    let response = forward_tcp_upstream(
        &query_packet(88, "example.test.", RecordType::A),
        &address,
        Duration::from_secs(2),
        0,
    )
    .unwrap();
    let response = Message::from_vec(&response).unwrap();
    assert_eq!(response.id(), 88);
    assert_eq!(response.answers().len(), 1);
    assert!(server.join().unwrap());
}

#[test]
fn forward_tcp_upstream_reports_connection_refused() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let error = forward_tcp_upstream(
        &query_packet(89, "example.test.", RecordType::A),
        &address,
        Duration::from_millis(250),
        0,
    )
    .unwrap_err();
    assert!(!error.is_empty());
}

#[test]
fn forward_tcp_upstream_reports_a_server_closing_before_the_response() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            drop(stream);
        }
    });
    let error = forward_tcp_upstream(
        &query_packet(90, "example.test.", RecordType::A),
        &address,
        Duration::from_millis(500),
        0,
    )
    .unwrap_err();
    assert!(!error.is_empty());
}

#[test]
fn forward_tcp_upstream_reports_a_truncated_response_body() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut len_buf = [0u8; 2];
            if stream.read_exact(&mut len_buf).is_ok() {
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut packet = vec![0u8; len];
                let _ = stream.read_exact(&mut packet);
            }
            let _ = stream.write_all(&4u16.to_be_bytes());
            let _ = stream.write_all(&[1u8]);
        }
    });
    let error = forward_tcp_upstream(
        &query_packet(91, "example.test.", RecordType::A),
        &address,
        Duration::from_millis(500),
        0,
    )
    .unwrap_err();
    assert!(!error.is_empty());
}

#[test]
fn tcp_resolver_serves_a_forwarded_query_on_loopback() {
    let (plain_addr, plain_handle) = spawn_plain_upstream();
    let port = unused_tcp_udp_port();
    let config = DnsResolverConfig {
        listen_port: port,
        upstreams: vec![plain_addr],
        upstream_timeout_ms: 5_000,
        ..Default::default()
    };
    let handle = start_resolver(config, FilterRuntime::default()).unwrap();
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let packet = query_packet(120, "allowed.test.", RecordType::A);
    client
        .write_all(&(packet.len() as u16).to_be_bytes())
        .unwrap();
    client.write_all(&packet).unwrap();
    let mut len_buf = [0u8; 2];
    client.read_exact(&mut len_buf).unwrap();
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut response = vec![0u8; len];
    client.read_exact(&mut response).unwrap();
    let response = Message::from_vec(&response).unwrap();
    assert_eq!(response.id(), 120);
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert!(plain_handle.join().unwrap());
    handle.shutdown();
}

#[test]
fn manual_encrypted_test_rejects_a_malformed_plaintext_fallback_response() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let plain_addr = socket.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        if let Ok((_, peer)) = socket.recv_from(&mut buf) {
            let _ = socket.send_to(b"bad", peer);
        }
    });
    let config = encrypted_test_config(plain_addr, true);
    let runtime = FilterRuntime::default();
    let error = test_encrypted_dns_path(&config, &runtime).unwrap_err();
    assert!(error.contains("invalid test response"), "{error}");
}

#[test]
fn encrypted_protocol_labels_match_user_facing_protocol_names() {
    assert_eq!(
        encrypted_dns_protocol_label(snm_core::EncryptedDnsProtocol::Tls),
        "DoT"
    );
    assert_eq!(
        encrypted_dns_protocol_label(snm_core::EncryptedDnsProtocol::Https),
        "DoH"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn forward_tcp_upstream_survives_an_immediate_upstream_reset_without_panicking() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let socket = socket2::SockRef::from(&stream);
            let _ = socket.set_linger(Some(Duration::ZERO));
            drop(stream);
        }
    });
    let error = forward_tcp_upstream(
        &query_packet(92, "example.test.", RecordType::A),
        &address,
        Duration::from_millis(500),
        0,
    )
    .unwrap_err();
    assert!(!error.is_empty());
}
