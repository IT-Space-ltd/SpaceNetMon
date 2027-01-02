use super::*;

#[test]
fn blocked_log_throttle_cache_has_incremental_cap() {
    let now = Instant::now();
    let mut logged = LruCache::new(MAX_BLOCKED_LOG_KEYS);
    for index in 0..MAX_BLOCKED_LOG_KEYS + 2 {
        assert!(blocked_log_insert(
            &mut logged,
            format!("flow-{index}"),
            now
        ));
    }
    assert_eq!(logged.len(), MAX_BLOCKED_LOG_KEYS);
    assert!(logged.peek("flow-0").is_none());
    assert!(logged.peek("flow-1").is_none());
    assert!(
        logged
            .peek(&format!("flow-{}", MAX_BLOCKED_LOG_KEYS + 1))
            .is_some()
    );
}

#[test]
fn program_rule_identity_and_hash_pin_are_distinguished() {
    let identity = ProcessIdentity {
        name: "test".into(),
        pid: Some(42),
        parent_name: None,
        path: Some("/usr/bin/test".into()),
        sha256: Some("a".repeat(64)),
        script_path: None,
        script_sha256: None,
        user: None,
    };
    let mut rule = FirewallRule {
        id: "program".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: snm_core::RuleDirection::Outbound,
        program: Some("/usr/bin/test".into()),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    assert_eq!(
        program_rule_relation(&rule, &identity),
        ProgramRuleRelation::Matches
    );
    rule.program_sha256 = Some("a".repeat(64));
    assert_eq!(
        program_rule_relation(&rule, &identity),
        ProgramRuleRelation::Matches
    );
    rule.program_sha256 = Some("b".repeat(64));
    assert_eq!(
        program_rule_relation(&rule, &identity),
        ProgramRuleRelation::ExecutableChanged
    );
    rule.program = Some("/usr/bin/other".into());
    assert_eq!(
        program_rule_relation(&rule, &identity),
        ProgramRuleRelation::DoesNotMatch
    );
}

#[test]
fn interpreted_programs_require_interpreter_and_script_identity() {
    let identity = ProcessIdentity {
        name: "python3".into(),
        pid: Some(42),
        parent_name: None,
        path: Some("/usr/bin/python3.12".into()),
        sha256: Some("a".repeat(64)),
        script_path: Some("/opt/app/main.py".into()),
        script_sha256: Some("c".repeat(64)),
        user: None,
    };
    let mut rule = FirewallRule {
        id: "script".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: snm_core::RuleDirection::Outbound,
        program: Some("/usr/bin/python3.12".into()),
        program_sha256: Some("a".repeat(64)),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    assert_eq!(
        program_rule_relation(&rule, &identity),
        ProgramRuleRelation::DoesNotMatch,
        "an interpreter-only rule must not cover unrelated scripts"
    );
    rule.program_script = Some("/opt/app/main.py".into());
    assert_eq!(
        program_rule_relation(&rule, &identity),
        ProgramRuleRelation::Matches
    );
    rule.program_script_sha256 = Some("c".repeat(64));
    assert_eq!(
        program_rule_relation(&rule, &identity),
        ProgramRuleRelation::Matches
    );
    rule.program_script_sha256 = Some("d".repeat(64));
    assert_eq!(
        program_rule_relation(&rule, &identity),
        ProgramRuleRelation::ExecutableChanged
    );
    rule.program_script = Some("/opt/app/other.py".into());
    assert_eq!(
        program_rule_relation(&rule, &identity),
        ProgramRuleRelation::DoesNotMatch
    );
}

#[test]
fn process_scanner_finds_the_current_exact_executable() {
    let exe = std::env::current_exe()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let rule = FirewallRule {
        id: "self-program".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: snm_core::RuleDirection::Outbound,
        program: Some(exe),
        protocol: Some("tcp".into()),
        lifetime: snm_core::RuleLifetime::UntilAppExits,
        ..Default::default()
    };
    let matches = scan_processes_matching_rules(&[rule]).unwrap();
    assert!(matches.contains("self-program"));
    let absent = FirewallRule {
        id: "absent-program".into(),
        program: Some("/definitely/not/a/spacenetmon-test-binary".into()),
        ..Default::default()
    };
    let matches = scan_processes_matching_rules(&[absent]).unwrap();
    assert!(matches.is_empty());
}

#[test]
fn fw02_prompt_detail_names_exact_ask_rule_or_mode_default() {
    let rule = FirewallRule {
        id: "ask-review".into(),
        enabled: true,
        action: RuleAction::Prompt,
        direction: snm_core::RuleDirection::Outbound,
        group: "User rules".into(),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let exact = prompt_trigger_detail(None, Some(&rule), 0x534e0001);
    assert!(exact.contains("\"ask-review\""));
    assert!(exact.contains("\"User rules\""));
    assert!(exact.contains("packet mark"));
    let fallback = prompt_trigger_detail(None, None, 0);
    assert!(fallback.contains("unmatched-connection Ask-mode default"));
    assert!(fallback.contains("No allow has been created"));
    let unattributed = prompt_trigger_detail(None, None, 0x534e0001);
    assert!(unattributed.contains("exact rule attribution is unavailable"));
    assert!(!unattributed.contains("unmatched-connection"));
    let forced = prompt_trigger_detail(Some("forced exact evidence".into()), Some(&rule), 0);
    assert_eq!(forced, "forced exact evidence");
}

#[test]
fn ipv4_tcp_flows_are_parsed() {
    let mut packet = vec![0_u8; 24];
    packet[0] = 0x45;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
    packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
    packet[20..24].copy_from_slice(&[0x30, 0x39, 0x01, 0xbb]);
    let flow = parse_flow(&packet).unwrap();
    assert_eq!(flow.source_port, 12345);
    assert_eq!(flow.destination_port, 443);
    assert_eq!(flow.protocol_name(), "tcp");
}
#[test]
fn ipv6_udp_flows_are_parsed() {
    let mut packet = vec![0_u8; 44];
    packet[0] = 0x60;
    packet[6] = 17;
    packet[8..24].copy_from_slice(&[0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    packet[24..40].copy_from_slice(&[0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    packet[40..44].copy_from_slice(&[0x04, 0xd2, 0x00, 0x35]);
    let flow = parse_flow(&packet).unwrap();
    assert_eq!(flow.version, 6);
    assert_eq!(flow.source_port, 1234);
    assert_eq!(flow.destination_port, 53);
    assert_eq!(flow.protocol_name(), "udp");
}

fn test_flow(destination_port: u16) -> FlowKey {
    FlowKey {
        version: 4,
        protocol: 6,
        source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        destination: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        source_port: 41000,
        destination_port,
    }
}

fn test_identity(path: Option<&str>, sha256: Option<String>, pid: Option<u32>) -> ProcessIdentity {
    ProcessIdentity {
        name: "test-process".into(),
        pid,
        parent_name: Some("test-parent".into()),
        path: path.map(str::to_string),
        sha256,
        script_path: None,
        script_sha256: None,
        user: Some("uid 1000".into()),
    }
}

fn test_prompt(id: &str, flow: &FlowKey, identity: &ProcessIdentity) -> FirewallPrompt {
    FirewallPrompt {
        id: id.into(),
        flow_key: flow.text(),
        process_name: identity.name.clone(),
        pid: identity.pid,
        parent_name: identity.parent_name.clone(),
        process_path: identity.path.clone(),
        process_sha256: identity.sha256.clone(),
        process_script_path: identity.script_path.clone(),
        process_script_sha256: identity.script_sha256.clone(),
        user: identity.user.clone(),
        destination: flow.destination.to_string(),
        destination_port: Some(flow.destination_port),
        protocol: flow.protocol_name(),
        interface: None,
        created_unix_ms: 1,
        expires_unix_ms: 2,
        detail: "test prompt".into(),
    }
}

fn test_shared() -> PromptShared {
    PromptShared {
        pending: Mutex::new(HashMap::new()),
        decisions: Mutex::new(Vec::new()),
        blocked_events: Mutex::new(Vec::new()),
        blocked_logged: Mutex::new(LruCache::new(MAX_BLOCKED_LOG_KEYS)),
        rule_hits: Mutex::new(HashMap::new()),
        program_rules: Mutex::new(HashMap::new()),
        prompt_rules: Mutex::new(HashMap::new()),
        condvar: Condvar::new(),
        overflow_count: AtomicUsize::new(0),
        next_id: AtomicU64::new(1),
        next_blocked_id: AtomicU64::new(1),
        timeout_seconds: AtomicU64::new(30),
    }
}

#[test]
fn cached_decision_flow_matching_is_exact_scoped_and_expiring() {
    let flow = test_flow(443);
    assert!(flow.text().contains("198.51.100.2:443"));
    let exact = CachedDecision {
        allow: true,
        exact_flow: Some(flow.text()),
        process_path: None,
        process_sha256: None,
        any_destination: false,
        destination_ip: Some(flow.destination),
        protocol: 6,
        destination_port: Some(443),
        expires_at: None,
        until_pid: None,
    };
    assert!(exact.matches_exact_flow(&flow));
    assert!(
        !exact.matches_scoped_flow(&flow, &test_identity(Some("/usr/bin/test"), None, Some(1)))
    );

    let scoped = CachedDecision {
        exact_flow: None,
        process_path: Some("/usr/bin/test".into()),
        process_sha256: Some("a".repeat(64)),
        any_destination: false,
        destination_ip: Some(flow.destination),
        protocol: 6,
        destination_port: Some(443),
        expires_at: None,
        until_pid: Some(u32::MAX),
        allow: false,
    };
    let identity = test_identity(Some("/usr/bin/test"), Some("a".repeat(64)), Some(u32::MAX));
    assert!(scoped.matches_scoped_flow(&flow, &identity));
    assert!(!scoped.matches_scoped_flow(
        &flow,
        &test_identity(Some("/usr/bin/test"), Some("b".repeat(64)), Some(u32::MAX))
    ));
    assert!(!scoped.matches_scoped_flow(
        &flow,
        &test_identity(None, Some("a".repeat(64)), Some(u32::MAX))
    ));
    assert!(!scoped.matches_scoped_flow(&test_flow(444), &identity));
    let mut other_flow = flow.clone();
    other_flow.destination = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));
    assert!(!scoped.matches_scoped_flow(&other_flow, &identity));

    let mut any = scoped.clone();
    any.any_destination = true;
    any.destination_port = None;
    assert!(any.flow_shape_matches(&other_flow));
    assert!(
        scoped.expired(Instant::now()),
        "u32::MAX must not be treated as a live pinned pid"
    );
    let mut expiring = scoped.clone();
    expiring.until_pid = None;
    expiring.expires_at = Some(Instant::now() - Duration::from_secs(1));
    assert!(expiring.expired(Instant::now()));
    expiring.expires_at = Some(Instant::now() + Duration::from_secs(60));
    assert!(!expiring.expired(Instant::now()));
}

#[test]
fn prompt_shared_records_rule_hits_and_bounded_attributed_blocked_events() {
    let shared = test_shared();
    shared.record_rule_hit("rule-a");
    shared.record_rule_hit("rule-a");
    let hits = shared.rule_hits.lock().unwrap();
    assert_eq!(hits["rule-a"].count, 2);
    assert!(hits["rule-a"].time_unix_ms > 0);
    drop(hits);

    let flow = test_flow(443);
    let mut rule = FirewallRule {
        id: "block-rule".into(),
        enabled: true,
        action: RuleAction::Reject,
        direction: snm_core::RuleDirection::Outbound,
        group: "User rules".into(),
        ..Default::default()
    };
    let identity = test_identity(Some("/usr/bin/test"), Some("a".repeat(64)), Some(42));
    let prompt = test_prompt("prompt-test", &flow, &identity);
    shared.record_blocked(
        Some(&prompt),
        &flow,
        "test rejection",
        BlockedDecisionEvidence {
            rule: Some(&rule),
            source: "test source",
            kind: "rule",
            subject: "block-rule",
        },
    );
    shared.record_blocked(
        Some(&prompt),
        &flow,
        "test rejection",
        BlockedDecisionEvidence {
            rule: Some(&rule),
            source: "test source",
            kind: "rule",
            subject: "block-rule",
        },
    );
    let events = shared.blocked_events.lock().unwrap();
    assert_eq!(events.len(), 1, "same flow/reason must be throttled");
    assert_eq!(events[0].process_name, "test-process");
    assert_eq!(events[0].decision_rule_action, "reject");
    assert_eq!(events[0].decision_rule_group, "User rules");
    assert_eq!(events[0].rule_id.as_deref(), Some("block-rule"));
    drop(events);

    rule.action = RuleAction::Block;
    for port in 20_000..20_205 {
        let flow = test_flow(port);
        shared.record_blocked(
            None,
            &flow,
            "bounded",
            BlockedDecisionEvidence {
                rule: Some(&rule),
                source: "test source",
                kind: "rule",
                subject: "block-rule",
            },
        );
    }
    let events = shared.blocked_events.lock().unwrap();
    assert_eq!(events.len(), 200);
    assert!(events.iter().all(|event| event.count == 1));
}

#[test]
fn remember_decision_stores_exact_scoped_ttl_and_safe_unidentified_fallbacks() {
    let shared = test_shared();
    let flow = test_flow(443);
    let identity = test_identity(
        Some("/usr/bin/test"),
        Some("a".repeat(64)),
        Some(std::process::id()),
    );
    let prompt = test_prompt("prompt-test", &flow, &identity);
    let mut decision = FirewallPromptDecision {
        allow: true,
        duration: PromptDuration::Once,
        ..Default::default()
    };
    shared.remember_decision(&flow, &prompt, &decision);
    assert_eq!(shared.cached_decision(&flow), Some(true));

    decision.duration = PromptDuration::FiveMinutes;
    decision.destination_scope = snm_core::PromptDestinationScope::AnyDestination;
    decision.port_scope = snm_core::PromptPortScope::AnyPort;
    shared.remember_decision(&flow, &prompt, &decision);
    let decisions = shared.decisions.lock().unwrap();
    let cached = decisions.last().unwrap();
    assert_eq!(cached.exact_flow, None);
    assert!(cached.any_destination);
    assert_eq!(cached.destination_port, None);
    assert!(cached.expires_at.is_some());
    assert_eq!(cached.until_pid, None);
    drop(decisions);

    let mut unidentified = prompt.clone();
    unidentified.pid = None;
    decision.duration = PromptDuration::UntilAppExits;
    shared.remember_decision(&flow, &unidentified, &decision);
    let decisions = shared.decisions.lock().unwrap();
    let cached = decisions.last().unwrap();
    assert!(
        cached.exact_flow.is_some(),
        "unidentifiable until-app-exits decisions must fall back to one exact flow"
    );
    assert!(cached.expires_at.is_some());
}

#[test]
fn scoped_decision_hash_change_is_explicitly_detected() {
    let shared = test_shared();
    let flow = test_flow(443);
    shared.decisions.lock().unwrap().push(CachedDecision {
        allow: true,
        exact_flow: None,
        process_path: Some("/usr/bin/test".into()),
        process_sha256: Some("old".repeat(32)),
        any_destination: false,
        destination_ip: Some(flow.destination),
        protocol: flow.protocol,
        destination_port: Some(flow.destination_port),
        expires_at: None,
        until_pid: None,
    });
    let changed = test_identity(Some("/usr/bin/test"), Some("new".repeat(32)), Some(42));
    assert!(shared.program_changed_for_scoped_decision(&flow, &changed));
    let unchanged = test_identity(Some("/usr/bin/test"), Some("old".repeat(32)), Some(42));
    assert!(!shared.program_changed_for_scoped_decision(&flow, &unchanged));
    let unknown = test_identity(None, None, None);
    assert!(!shared.program_changed_for_scoped_decision(&flow, &unknown));
}

#[test]
fn blocked_log_insert_throttles_recent_and_retains_only_fresh_keys() {
    let now = Instant::now();
    let mut logged = LruCache::new(8);
    assert!(blocked_log_insert(&mut logged, "fresh".into(), now));
    assert!(!blocked_log_insert(&mut logged, "fresh".into(), now));
    logged.insert("old-minute".into(), now - Duration::from_secs(61));
    assert!(blocked_log_insert(&mut logged, "old-minute".into(), now));
    logged.insert("stale".into(), now - Duration::from_secs(601));
    assert!(blocked_log_insert(&mut logged, "another".into(), now));
    assert!(logged.peek("stale").is_none());
}

#[test]
fn real_process_identity_and_unknown_socket_fallback_are_explicit() {
    let identity =
        process_identity_for_pid(std::process::id(), Some("uid test".into()), true, true);
    assert_eq!(identity.pid, Some(std::process::id()));
    assert!(!identity.name.is_empty());
    assert!(identity.path.is_some());
    assert!(identity.sha256.is_some());
    assert_eq!(identity.user.as_deref(), Some("uid test"));

    let flow = test_flow(9);
    let unknown = process_identity(&flow);
    assert_eq!(unknown.name, "unknown process");
    assert_eq!(unknown.pid, None);
    let unknown_block = process_identity_for_block_log(&flow);
    assert_eq!(unknown_block.name, "unknown process");
}

fn prompt_engine_without_worker() -> Option<FirewallPromptEngine> {
    let queue = Queue::open().ok()?;
    Some(FirewallPromptEngine {
        shared: Arc::new(test_shared()),
        queue: Arc::new(Mutex::new(queue)),
        program_queue_bound: Arc::new(AtomicBool::new(false)),
        stop: Arc::new(AtomicBool::new(false)),
        shutdown_pipe: ShutdownPipe::new().ok()?,
        worker: None,
    })
}

#[test]
fn prompt_engine_state_accessors_decision_and_shutdown_are_observable() {
    // Opening the netlink queue socket is normally unprivileged, but the
    // exact capability shape is platform/kernel dependent. When the host
    // refuses even that socket this state-machine behavior cannot be
    // constructed and the test is an explicit environment no-op.
    let Some(mut engine) = prompt_engine_without_worker() else {
        return;
    };
    let flow = test_flow(443);
    let identity = test_identity(Some("/usr/bin/test"), Some("a".repeat(64)), Some(42));
    let mut older = test_prompt("prompt-old", &flow, &identity);
    older.created_unix_ms = 1;
    let mut newer = test_prompt("prompt-new", &flow, &identity);
    newer.created_unix_ms = 2;
    {
        let mut pending = engine.shared.pending.lock().unwrap();
        pending.insert(
            "newer-key".into(),
            PendingPrompt {
                prompt: newer.clone(),
                flow: flow.clone(),
                decision: None,
            },
        );
        pending.insert(
            "older-key".into(),
            PendingPrompt {
                prompt: older.clone(),
                flow: flow.clone(),
                decision: None,
            },
        );
    }

    let listed = engine.list();
    assert_eq!(
        listed
            .iter()
            .map(|prompt| prompt.id.as_str())
            .collect::<Vec<_>>(),
        vec!["prompt-old", "prompt-new"]
    );
    assert_eq!(
        engine.get_prompt("prompt-new").map(|prompt| prompt.id),
        Some("prompt-new".to_string())
    );
    assert!(engine.get_prompt("missing").is_none());

    engine.shared.overflow_count.store(7, Ordering::SeqCst);
    assert_eq!(engine.overflow_count(), 7);
    engine.set_timeout_seconds(0);
    assert_eq!(engine.shared.timeout_seconds.load(Ordering::SeqCst), 1);
    engine.set_timeout_seconds(12);
    assert_eq!(engine.shared.timeout_seconds.load(Ordering::SeqCst), 12);

    let rule = FirewallRule {
        id: "rule-a".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: snm_core::RuleDirection::Outbound,
        group: "User rules".into(),
        ..Default::default()
    };
    engine.shared.rule_hits.lock().unwrap().insert(
        "rule-a".into(),
        FirewallRuleHit {
            rule_id: "rule-a".into(),
            count: 2,
            time_unix_ms: 10,
        },
    );
    let hits = engine.drain_rule_hits();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_id, "rule-a");
    assert!(engine.drain_rule_hits().is_empty());

    engine.shared.record_blocked(
        Some(&newer),
        &flow,
        "test block",
        BlockedDecisionEvidence {
            rule: Some(&rule),
            source: "test source",
            kind: "rule",
            subject: "rule-a",
        },
    );
    let events = engine.drain_blocked_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].rule_id.as_deref(), Some("rule-a"));
    assert!(engine.drain_blocked_events().is_empty());

    let prompt_rules = HashMap::from([(11, rule.clone())]);
    engine.update_prompt_rules(prompt_rules.clone());
    assert_eq!(
        engine
            .shared
            .prompt_rules
            .lock()
            .unwrap()
            .get(&11)
            .map(|rule| rule.id.as_str()),
        Some("rule-a")
    );
    assert!(
        engine.update_program_rules(HashMap::new(), false).is_ok(),
        "an empty program-rule set must not need a kernel queue bind"
    );
    assert!(engine.shared.program_rules.lock().unwrap().is_empty());
    engine.set_fail_open(true);

    let decision = FirewallPromptDecision::once(true);
    let decided = engine.decide("prompt-new", decision.clone()).unwrap();
    assert_eq!(decided.id, "prompt-new");
    {
        let pending = engine.shared.pending.lock().unwrap();
        let stored = pending
            .values()
            .find(|pending| pending.prompt.id == "prompt-new")
            .unwrap();
        assert_eq!(
            stored.decision.as_ref().map(|decision| decision.allow),
            Some(true)
        );
    }
    let cached = engine.shared.decisions.lock().unwrap();
    assert!(
        cached
            .iter()
            .any(|cached| cached.exact_flow.as_deref() == Some(&flow.text()) && cached.allow)
    );
    drop(cached);
    assert!(engine.decide("missing", decision).is_err());

    engine.shutdown();
    assert!(engine.stop.load(Ordering::SeqCst));
    assert!(engine.worker.is_none());
}

#[test]
fn program_facts_prompt_preserves_application_identity_and_rule_detail() {
    let flow = test_flow(8443);
    let identity = test_identity(Some("/usr/bin/python3"), Some("b".repeat(64)), Some(4242));
    let rule = FirewallRule {
        id: "program-rule".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: snm_core::RuleDirection::Outbound,
        group: "User rules".into(),
        ..Default::default()
    };
    let prompt = program_facts_prompt(&flow, &identity, &rule, "program-id".into());
    assert_eq!(prompt.id, "program-id");
    assert_eq!(prompt.flow_key, flow.text());
    assert_eq!(prompt.process_name, "test-process");
    assert_eq!(prompt.pid, Some(4242));
    assert_eq!(prompt.process_path.as_deref(), Some("/usr/bin/python3"));
    assert_eq!(prompt.destination_port, Some(8443));
    assert!(prompt.detail.contains("program-rule"));
}

#[test]
fn block_log_engine_marks_events_and_shutdown_are_observable() {
    let mut engine = FirewallBlockLogEngine {
        events: Arc::new(Mutex::new(Vec::new())),
        rule_marks: Arc::new(Mutex::new(HashMap::new())),
        stop: Arc::new(AtomicBool::new(false)),
        shutdown_pipe: ShutdownPipe::new().unwrap(),
        worker: None,
    };
    let rule = FirewallRule {
        id: "marked".into(),
        ..Default::default()
    };
    engine.update_rule_marks(HashMap::from([(42, rule.clone())]));
    assert_eq!(
        engine
            .rule_marks
            .lock()
            .unwrap()
            .get(&42)
            .map(|rule| rule.id.as_str()),
        Some("marked")
    );
    assert!(engine.drain_blocked_events().is_empty());
    engine
        .events
        .lock()
        .unwrap()
        .push(FirewallBlockedConnection {
            id: "event".into(),
            time_unix_ms: 1,
            process_name: "process".into(),
            pid: None,
            process_path: None,
            source: "192.0.2.1".into(),
            source_port: Some(1000),
            destination: "198.51.100.2".into(),
            destination_port: Some(443),
            protocol: "tcp".into(),
            direction: "outbound".into(),
            rule_id: Some("marked".into()),
            reason: "test".into(),
            decision_source: "test".into(),
            decision_kind: "rule".into(),
            decision_subject: "marked".into(),
            decision_rule_action: "block".into(),
            decision_rule_group: String::new(),
            count: 1,
        });
    let drained = engine.drain_blocked_events();
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].id, "event");
    assert!(engine.drain_blocked_events().is_empty());
    engine.shutdown();
    assert!(engine.stop.load(Ordering::SeqCst));
}
#[test]
fn missing_process_identity_uses_pid_fallbacks() {
    let identity = process_identity_for_pid(u32::MAX, None, true, true);
    assert_eq!(identity.name, format!("pid {u32_max}", u32_max = u32::MAX));
    assert_eq!(identity.path, None);
    assert_eq!(identity.sha256, None);
}
