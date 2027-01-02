use super::*;
use crate::assistant::facts::{FactCollectorInput, collect_facts};
use crate::assistant::status_history::test_support::status_history_snapshot_for_test;
use crate::assistant::status_history::{
    StatusHistoryRow, StatusHistorySource, StatusHistoryState, StatusReasonCode,
};
use crate::assistant::store::AssistantDismissal;
use crate::network::{NetworkDevice, NetworkInventory};
use snm_core::{
    FirewallDaemonStatus, FirewallRule, FirewallRuleGroup, ForwardedDeviceMatchBy,
    ForwardedDeviceRule, ForwardedDeviceRuleAction, ForwardedDeviceRuleDirection,
    ForwardedDeviceRuleExpiry, ForwardingPolicy, RuleAction, RuleDirection, RuleLifetime,
    RulePriority,
};

const NOW: i64 = 100 * DAY_MS;
const NOW_U64: u64 = NOW as u64;

fn group(name: &str) -> FirewallRuleGroup {
    FirewallRuleGroup {
        name: name.into(),
        enabled: true,
        built_in: false,
        protected: false,
        note: String::new(),
    }
}

fn rule(id: &str) -> FirewallRule {
    FirewallRule {
        id: id.into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        remote_host: Some("example.com".into()),
        remote_ports: vec![PortRange::single(443)],
        protocol: Some("tcp".into()),
        lifetime: RuleLifetime::Permanent,
        priority: RulePriority::Normal,
        group: "User rules".into(),
        note: "user note".into(),
        created_unix_ms: NOW_U64.saturating_sub(40 * 24 * 60 * 60 * 1000),
        ..FirewallRule::default()
    }
}

fn status_with_rules(rules: Vec<FirewallRule>) -> FirewallDaemonStatus {
    FirewallDaemonStatus {
        enabled: true,
        active: true,
        input_policy: "drop".into(),
        mode: "silent_deny".into(),
        prompt_fail_open: false,
        rule_count: rules.len(),
        rules,
        rule_groups: vec![group("User rules")],
        ..FirewallDaemonStatus::default()
    }
}

fn evaluate_status(status: &FirewallDaemonStatus) -> RulesPolicyEvaluation {
    evaluate_status_with_dismissals(status, &[])
}

fn evaluate_status_with_dismissals(
    status: &FirewallDaemonStatus,
    dismissals: &[AssistantDismissal],
) -> RulesPolicyEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(status),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_rules_policy(
        &snapshot,
        RulesPolicyContext {
            dismissals: Some(dismissals),
            ..RulesPolicyContext::default()
        },
    )
}

fn finding<'a>(evaluation: &'a RulesPolicyEvaluation, kind: &str) -> Option<&'a Finding> {
    evaluation
        .findings
        .iter()
        .find(|finding| finding.kind.as_str() == kind)
}

fn fact_text(finding: &Finding, name: &str) -> Option<String> {
    match finding.facts.get(&FactKey::new(name).ok()?) {
        Some(FactValue::Text(value)) => Some(value.clone()),
        Some(FactValue::Integer(value)) => Some(value.to_string()),
        _ => None,
    }
}

#[test]
fn unused_rule_thresholds_and_temporary_not_when_are_exact() {
    let mut fires = rule("old-unused");
    fires.created_unix_ms = NOW_U64 - 40 * 24 * 60 * 60 * 1000;
    fires.last_hit_unix_ms = NOW_U64 - (UNUSED_RULE_WITHOUT_HIT_MS as u64);
    let evaluation = evaluate_status(&status_with_rules(vec![fires]));
    let unused = finding(&evaluation, "PB-R01").expect("exact no-hit threshold fires");
    assert_eq!(fact_text(unused, "days"), Some("30".into()));

    let mut recent_hit = rule("recent-hit");
    recent_hit.last_hit_unix_ms = NOW_U64 - (UNUSED_RULE_WITHOUT_HIT_MS as u64) + 1;
    assert!(
        finding(
            &evaluate_status(&status_with_rules(vec![recent_hit])),
            "PB-R01"
        )
        .is_none(),
        "one millisecond inside the no-hit window must not fire"
    );

    let mut young = rule("young");
    young.created_unix_ms = NOW_U64 - 20 * 24 * 60 * 60 * 1000;
    young.last_hit_unix_ms = 0;
    assert!(finding(&evaluate_status(&status_with_rules(vec![young])), "PB-R01").is_none());

    let mut temporary = rule("temporary");
    temporary.lifetime = RuleLifetime::Timed { seconds: 3600 };
    temporary.last_hit_unix_ms = 0;
    assert!(
        finding(
            &evaluate_status(&status_with_rules(vec![temporary])),
            "PB-R01"
        )
        .is_none(),
        "temporary rules implement the card not_when clause"
    );
}

#[test]
fn duplicate_rule_positive_and_negative_scope_tests_are_deterministic() {
    let mut older = rule("duplicate-old");
    older.created_unix_ms = NOW_U64 - 50_000;
    let mut newer = rule("duplicate-new");
    newer.created_unix_ms = NOW_U64 - 40_000;
    let evaluation = evaluate_status(&status_with_rules(vec![older, newer]));
    let duplicate = finding(&evaluation, "PB-R02").expect("exact duplicate fires");
    assert_eq!(duplicate.subject.id, "duplicate-new");
    assert_eq!(
        fact_text(duplicate, "other_rule_name"),
        Some("duplicate-old".into())
    );

    let first = rule("duplicate-a");
    let mut different = rule("duplicate-b");
    different.remote_ports = vec![PortRange::single(444)];
    assert!(
        finding(
            &evaluate_status(&status_with_rules(vec![first, different])),
            "PB-R02"
        )
        .is_none()
    );

    let first = rule("duplicate-user-a");
    let mut different_user = rule("duplicate-user-b");
    different_user.user = Some("alice".into());
    assert!(
        finding(
            &evaluate_status(&status_with_rules(vec![first, different_user])),
            "PB-R02"
        )
        .is_none(),
        "different user limits are not exact duplicates"
    );
}

fn shadow_pair() -> (FirewallRule, FirewallRule) {
    let mut upper = rule("broad-high");
    upper.priority = RulePriority::High;
    upper.remote_host = None;
    upper.remote_ports.clear();
    upper.protocol = None;
    let mut lower = rule("narrow-normal");
    lower.action = RuleAction::Block;
    (upper, lower)
}

#[test]
fn shadowed_rule_positive_negative_and_temporary_not_when() {
    let (upper, lower) = shadow_pair();
    let evaluation = evaluate_status(&status_with_rules(vec![upper, lower]));
    let shadowed = finding(&evaluation, "PB-R03").expect("proven covering rule shadows");
    assert_eq!(shadowed.subject.id, "narrow-normal");
    assert_eq!(
        fact_text(shadowed, "shadow_rule_name"),
        Some("broad-high".into())
    );

    let (mut upper, lower) = shadow_pair();
    upper.lifetime = RuleLifetime::Timed { seconds: 86_400 };
    assert!(
        finding(
            &evaluate_status(&status_with_rules(vec![upper, lower])),
            "PB-R03"
        )
        .is_none(),
        "temporary upper rules are conservatively excluded because exact remaining expiry is unavailable"
    );

    let (mut upper, lower) = shadow_pair();
    upper.remote_ports = vec![PortRange::single(80)];
    assert!(
        finding(
            &evaluate_status(&status_with_rules(vec![upper, lower])),
            "PB-R03"
        )
        .is_none(),
        "a partial port overlap is not proof of shadowing"
    );
}

#[test]
fn allow_any_positive_and_narrow_negative() {
    let mut broad = rule("allow-any");
    broad.remote_host = None;
    broad.remote_ports.clear();
    broad.protocol = None;
    let evaluation = evaluate_status(&status_with_rules(vec![broad]));
    let allow_any = finding(&evaluation, "PB-R04").expect("unrestricted allow fires");
    assert_eq!(fact_text(allow_any, "direction"), Some("outgoing".into()));

    let narrow = rule("narrow");
    assert!(finding(&evaluate_status(&status_with_rules(vec![narrow])), "PB-R04").is_none());

    let mut protocol_limited = rule("protocol-limited-any");
    protocol_limited.remote_host = None;
    protocol_limited.remote_ports.clear();
    assert!(
        finding(
            &evaluate_status(&status_with_rules(vec![protocol_limited])),
            "PB-R04"
        )
        .is_none(),
        "a protocol restriction means the rule does not allow all traffic"
    );
}

#[test]
fn inbound_open_positive_and_source_or_interface_limits_are_negative() {
    let mut open = rule("open-inbound");
    open.direction = RuleDirection::Inbound;
    open.remote_host = None;
    open.remote_ports = vec![PortRange::single(22)];
    let evaluation = evaluate_status(&status_with_rules(vec![open]));
    let inbound = finding(&evaluation, "PB-R05").expect("open inbound port fires");
    assert_eq!(fact_text(inbound, "port"), Some("22".into()));
    assert_eq!(fact_text(inbound, "protocol"), Some("tcp".into()));

    let mut limited = rule("limited-inbound");
    limited.direction = RuleDirection::Inbound;
    limited.remote_host = Some("192.0.2.10".into());
    assert!(
        finding(
            &evaluate_status(&status_with_rules(vec![limited])),
            "PB-R05"
        )
        .is_none()
    );

    let mut interface_limited = rule("interface-inbound");
    interface_limited.direction = RuleDirection::Inbound;
    interface_limited.remote_host = None;
    interface_limited.interface = Some("lan0".into());
    assert!(
        finding(
            &evaluate_status(&status_with_rules(vec![interface_limited])),
            "PB-R05"
        )
        .is_none()
    );
}

#[test]
fn default_allow_policy_positive_negative_and_dismissal_not_when() {
    let mut status = status_with_rules(Vec::new());
    status.input_policy = "allow_all".into();
    status.mode = "silent_allow".into();
    let evaluation = evaluate_status(&status);
    assert_eq!(
        evaluation
            .findings
            .iter()
            .filter(|finding| finding.kind.as_str() == "PB-R06")
            .count(),
        2
    );

    let outbound = evaluation
        .findings
        .iter()
        .find(|finding| finding.subject.id == "firewall.default.outbound")
        .expect("outbound default finding exists");
    let dismissal = AssistantDismissal {
        finding_key: outbound.stable_key(),
        scope: DismissalScope::ThirtyDays,
        until: Some((NOW / 1000) + 60),
    };
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(&status),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    let suppressed = evaluate_rules_policy(
        &snapshot,
        RulesPolicyContext {
            dismissals: Some(&[dismissal]),
            ..RulesPolicyContext::default()
        },
    );
    assert!(!suppressed.findings.iter().any(|finding| {
        finding.kind.as_str() == "PB-R06" && finding.subject.id == "firewall.default.outbound"
    }));

    for inactive_until in [Some((NOW / 1000) - 1), None] {
        let inactive = AssistantDismissal {
            finding_key: outbound.stable_key(),
            scope: DismissalScope::ThirtyDays,
            until: inactive_until,
        };
        let unsuppressed = evaluate_rules_policy(
            &snapshot,
            RulesPolicyContext {
                dismissals: Some(std::slice::from_ref(&inactive)),
                ..RulesPolicyContext::default()
            },
        );
        assert!(
            unsuppressed.findings.iter().any(|finding| {
                finding.kind.as_str() == "PB-R06"
                    && finding.subject.id == "firewall.default.outbound"
            }),
            "expired or timestamp-less thirty-day dismissals must not suppress forever"
        );
    }

    status.input_policy = "drop".into();
    status.mode = "silent_deny".into();
    assert!(finding(&evaluate_status(&status), "PB-R06").is_none());
}

#[test]
fn priority_conflict_positive_negative_and_exact_scope() {
    let allow = rule("conflict-allow");
    let mut block = rule("conflict-block");
    block.action = RuleAction::Block;
    let evaluation = evaluate_status(&status_with_rules(vec![allow, block]));
    let conflict = finding(&evaluation, "PB-R10").expect("opposite equal-priority rules fire");
    assert_eq!(conflict.severity, Severity::Medium);

    let allow = rule("same-action-a");
    let mut high = rule("same-action-b");
    high.action = RuleAction::Block;
    high.priority = RulePriority::High;
    assert!(
        finding(
            &evaluate_status(&status_with_rules(vec![allow, high])),
            "PB-R10"
        )
        .is_none(),
        "different priorities are ordered rather than conflicting"
    );
}

#[test]
fn rule_without_note_age_boundary_and_builtin_not_when() {
    let mut no_note = rule("no-note");
    no_note.note.clear();
    no_note.created_unix_ms = NOW_U64 - (RULE_WITHOUT_NOTE_MIN_AGE_MS as u64);
    assert!(
        finding(
            &evaluate_status(&status_with_rules(vec![no_note])),
            "PB-R11"
        )
        .is_some(),
        "exact seven-day threshold fires"
    );

    let mut young = rule("young-no-note");
    young.note.clear();
    young.created_unix_ms = NOW_U64 - (RULE_WITHOUT_NOTE_MIN_AGE_MS as u64) + 1;
    assert!(finding(&evaluate_status(&status_with_rules(vec![young])), "PB-R11").is_none());

    let mut builtin = rule("builtin-catalog-rule");
    builtin.note.clear();
    builtin.created_unix_ms = NOW_U64 - (RULE_WITHOUT_NOTE_MIN_AGE_MS as u64);
    assert!(
        finding(
            &evaluate_status(&status_with_rules(vec![builtin])),
            "PB-R11"
        )
        .is_none(),
        "built-in catalog rules are suppressed by the not_when clause"
    );
}

#[test]
fn ungrouped_rule_count_boundary() {
    let make_rules = |count: usize| {
        (0..count)
            .map(|index| {
                let mut item = rule(&format!("ungrouped-{index}"));
                item.group.clear();
                item.remote_host = Some(format!("host{index}.example"));
                item
            })
            .collect::<Vec<_>>()
    };
    assert!(
        finding(
            &evaluate_status(&status_with_rules(make_rules(10))),
            "PB-R12"
        )
        .is_none()
    );
    let evaluation = evaluate_status(&status_with_rules(make_rules(11)));
    let ungrouped = finding(&evaluation, "PB-R12").expect("more than ten ungrouped rules fires");
    assert_eq!(fact_text(ungrouped, "count"), Some("11".into()));

    let status = status_with_rules(make_rules(11));
    let mut snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(&status),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    let truncated_key =
        FactKey::new("firewall.status.rule_rows_truncated").expect("valid truncation fact key");
    for fact in &mut snapshot.facts {
        if fact.key == truncated_key {
            fact.value = FactValue::Integer(1);
        }
    }
    let truncated = evaluate_rules_policy(&snapshot, RulesPolicyContext::default());
    assert!(
        finding(&truncated, "PB-R12").is_none(),
        "a truncated rule inventory cannot prove the exact ungrouped count variable"
    );
}

#[test]
fn ungrouped_not_when_requires_no_groups_and_persistent_dismissal() {
    let make_rules = || {
        (0..11)
            .map(|index| {
                let mut item = rule(&format!("dismissed-ungrouped-{index}"));
                item.group.clear();
                item.remote_host = Some(format!("dismissed-host{index}.example"));
                item
            })
            .collect::<Vec<_>>()
    };
    let dismissal = AssistantDismissal {
        finding_key: StableKey::from_canonical("PB-R12|system|firewall.ungrouped_rules")
            .expect("valid stable key"),
        scope: DismissalScope::ThirtyDays,
        until: Some((NOW / 1000) + 60),
    };

    let with_groups = status_with_rules(make_rules());
    assert!(
        finding(
            &evaluate_status_with_dismissals(&with_groups, std::slice::from_ref(&dismissal)),
            "PB-R12"
        )
        .is_some(),
        "a dismissal alone does not suppress while the user has groups"
    );

    let mut without_groups = status_with_rules(make_rules());
    without_groups.rule_groups.clear();
    assert!(
        finding(
            &evaluate_status_with_dismissals(&without_groups, std::slice::from_ref(&dismissal)),
            "PB-R12"
        )
        .is_none(),
        "the exact not_when clause suppresses only with no groups plus an active dismissal"
    );

    let once = AssistantDismissal {
        scope: DismissalScope::Once,
        until: None,
        ..dismissal
    };
    assert!(
        finding(
            &evaluate_status_with_dismissals(&without_groups, std::slice::from_ref(&once)),
            "PB-R12"
        )
        .is_some(),
        "once-dismissal occurrence consumption is workflow state and is not reused forever"
    );
}

#[test]
fn broad_port_threshold_and_narrow_not_when() {
    let mut broad = rule("broad-ports");
    broad.remote_ports = vec![PortRange {
        start: 1,
        end: 1001,
    }];
    let evaluation = evaluate_status(&status_with_rules(vec![broad]));
    let broad_finding = finding(&evaluation, "PB-R13").expect("1001 ports exceed the threshold");
    assert_eq!(
        fact_text(broad_finding, "port_range"),
        Some("1-1001".into())
    );

    let mut boundary = rule("boundary-ports");
    boundary.remote_ports = vec![PortRange {
        start: 1,
        end: 1000,
    }];
    assert!(
        finding(
            &evaluate_status(&status_with_rules(vec![boundary])),
            "PB-R13"
        )
        .is_none(),
        "exactly 1000 ports does not exceed the over-1000 threshold"
    );

    let mut narrow = rule("narrow-broad-ports");
    narrow.remote_ports = vec![PortRange {
        start: 1,
        end: 2000,
    }];
    narrow.program = Some("/usr/bin/example".into());
    assert!(
        finding(&evaluate_status(&status_with_rules(vec![narrow])), "PB-R13").is_none(),
        "one app plus one destination implements the not_when clause"
    );

    let mut wildcard_destination = rule("wildcard-broad-ports");
    wildcard_destination.remote_ports = vec![PortRange {
        start: 1,
        end: 2000,
    }];
    wildcard_destination.program = Some("/usr/bin/example".into());
    wildcard_destination.remote_host = Some("*.example.com".into());
    assert!(
        finding(
            &evaluate_status(&status_with_rules(vec![wildcard_destination])),
            "PB-R13"
        )
        .is_some(),
        "a wildcard destination is not the single-destination not_when case"
    );
}

fn forwarded_status(device_rules: Vec<ForwardedDeviceRule>) -> FirewallDaemonStatus {
    let mut status = status_with_rules(Vec::new());
    status.forwarding.enabled = true;
    status.forwarding.device_rules = device_rules;
    status.forwarding_traffic.available = true;
    status.forwarding_traffic.top_talkers = vec![snm_core::ForwardedDeviceTrafficCounter {
        address: "192.168.1.20".into(),
        family: "ipv4".into(),
        packets: 3,
        bytes: 300,
        expires_seconds: 60,
    }];
    status
}

#[test]
fn forwarded_device_without_rules_positive_covered_negative_and_forwarding_not_when() {
    let evaluation = evaluate_status(&forwarded_status(Vec::new()));
    let unmanaged = finding(&evaluation, "PB-R15").expect("uncovered forwarded address fires");
    assert_eq!(
        fact_text(unmanaged, "device_name"),
        Some("192.168.1.20".into())
    );

    let status = forwarded_status(Vec::new());
    let mut snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(&status),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    let truncated_key = FactKey::new("firewall.status.forwarded_rule_rows_truncated")
        .expect("valid truncation fact key");
    for fact in &mut snapshot.facts {
        if fact.key == truncated_key {
            fact.value = FactValue::Integer(1);
        }
    }
    let truncated = evaluate_rules_policy(&snapshot, RulesPolicyContext::default());
    assert!(
        finding(&truncated, "PB-R15").is_none(),
        "a truncated forwarded-rule inventory cannot prove that no device rule exists"
    );

    let covered_rule = ForwardedDeviceRule {
        id: "device-rule".into(),
        device_ips: vec!["192.168.1.20".into()],
        enabled: true,
        expiry: ForwardedDeviceRuleExpiry::Never,
        ..ForwardedDeviceRule::default()
    };
    assert!(
        finding(
            &evaluate_status(&forwarded_status(vec![covered_rule])),
            "PB-R15"
        )
        .is_none(),
        "an enabled exact-IP device rule covers the observed source"
    );

    let mut off = forwarded_status(Vec::new());
    off.forwarding.enabled = false;
    assert!(
        finding(&evaluate_status(&off), "PB-R15").is_none(),
        "forwarding off implements the card not_when clause"
    );
}

#[test]
fn evaluation_is_repeatable_and_preserves_prior_first_seen() {
    let mut unused = rule("old-unused");
    unused.last_hit_unix_ms = 0;
    let status = status_with_rules(vec![unused]);
    let first = evaluate_status(&status);
    let second = evaluate_status(&status);
    assert_eq!(first, second);

    let unused_finding = finding(&first, "PB-R01").expect("unused finding exists");
    let prior_seen = UnixMillis(1234);
    let prior = BTreeMap::from([(unused_finding.stable_key(), prior_seen)]);
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(&status),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    let with_prior = evaluate_rules_policy(
        &snapshot,
        RulesPolicyContext {
            prior_first_seen: Some(&prior),
            ..RulesPolicyContext::default()
        },
    );
    assert_eq!(
        finding(&with_prior, "PB-R01")
            .expect("finding remains")
            .first_seen,
        prior_seen
    );
}

fn batch2_system_status() -> FirewallDaemonStatus {
    let mut status = status_with_rules(Vec::new());
    status.backend = "linux-nftables".into();
    status.rule_groups.clear();
    status
}

#[test]
fn batch2_firewall_system_state_positive_and_negative_cases() {
    let clean = batch2_system_status();
    let clean_evaluation = evaluate_status(&clean);
    for kind in [
        "PB-R17", "PB-R18", "PB-R19", "PB-R20", "PB-R21", "PB-R22", "PB-R23", "PB-R24", "PB-R25",
        "PB-R26", "PB-R27", "PB-R28",
    ] {
        assert!(
            finding(&clean_evaluation, kind).is_none(),
            "clean firewall baseline unexpectedly fired {kind}"
        );
    }

    let mut inactive = batch2_system_status();
    inactive.active = false;
    let inactive_evaluation = evaluate_status(&inactive);
    let backend = finding(&inactive_evaluation, "PB-R17").expect("enabled inactive firewall fires");
    assert_eq!(fact_text(backend, "backend"), Some("linux-nftables".into()));

    let mut warning = batch2_system_status();
    warning.warnings = vec!["backend table missing".into()];
    let warning_evaluation = evaluate_status(&warning);
    assert!(finding(&warning_evaluation, "PB-R18").is_some());

    let mut error = batch2_system_status();
    error.last_error = "apply failed".into();
    let error_evaluation = evaluate_status(&error);
    let error_finding = finding(&error_evaluation, "PB-R19").expect("last error fires");
    assert_eq!(
        fact_text(error_finding, "error"),
        Some("apply failed".into())
    );

    let mut fail_open = batch2_system_status();
    fail_open.prompt_fail_open = true;
    assert!(finding(&evaluate_status(&fail_open), "PB-R20").is_some());

    let mut threat_inactive = batch2_system_status();
    threat_inactive.threat_firewall_enabled = true;
    threat_inactive.threat_firewall_active = false;
    assert!(finding(&evaluate_status(&threat_inactive), "PB-R21").is_some());

    let mut threat_empty = batch2_system_status();
    threat_empty.threat_firewall_enabled = true;
    threat_empty.threat_firewall_active = true;
    threat_empty.threat_firewall_indicators = 0;
    assert!(finding(&evaluate_status(&threat_empty), "PB-R22").is_some());
    threat_empty.threat_firewall_indicators = 1;
    assert!(finding(&evaluate_status(&threat_empty), "PB-R22").is_none());

    let mut bypass_inactive = batch2_system_status();
    bypass_inactive.dns_bypass_enabled = true;
    bypass_inactive.dns_bypass_active = false;
    assert!(finding(&evaluate_status(&bypass_inactive), "PB-R23").is_some());
    bypass_inactive.dns_bypass_active = true;
    assert!(finding(&evaluate_status(&bypass_inactive), "PB-R23").is_none());

    let mut public_doh = batch2_system_status();
    public_doh.dns_bypass.enabled = true;
    public_doh.dns_bypass.block_public_doh = false;
    assert!(finding(&evaluate_status(&public_doh), "PB-R24").is_some());
    public_doh.dns_bypass.block_public_doh = true;
    assert!(finding(&evaluate_status(&public_doh), "PB-R24").is_none());

    let mut forwarding_accept = batch2_system_status();
    forwarding_accept.forwarding.enabled = true;
    forwarding_accept.forwarding.policy = ForwardingPolicy::Accept;
    assert!(finding(&evaluate_status(&forwarding_accept), "PB-R25").is_some());
    forwarding_accept.forwarding.policy = ForwardingPolicy::Drop;
    assert!(finding(&evaluate_status(&forwarding_accept), "PB-R25").is_none());

    let mut forwarding_unavailable = batch2_system_status();
    forwarding_unavailable.forwarding.enabled = true;
    forwarding_unavailable.forwarding_traffic.available = false;
    assert!(finding(&evaluate_status(&forwarding_unavailable), "PB-R26").is_some());
    forwarding_unavailable.forwarding_traffic.available = true;
    assert!(finding(&evaluate_status(&forwarding_unavailable), "PB-R26").is_none());

    let mut forwarding_full = batch2_system_status();
    forwarding_full.forwarding_traffic.top_talker_set_full = true;
    forwarding_full.forwarding_traffic.tracked_devices = 1024;
    let full_evaluation = evaluate_status(&forwarding_full);
    let full = finding(&full_evaluation, "PB-R27").expect("full forwarded evidence fires");
    assert_eq!(
        fact_text(full, "retained_forwarded_source_count"),
        Some("1024".into())
    );

    let mut large = batch2_system_status();
    large.rule_count = 200;
    let large_evaluation = evaluate_status(&large);
    let large_finding = finding(&large_evaluation, "PB-R28").expect("200 rules fire");
    assert_eq!(
        fact_text(large_finding, "firewall_rule_count"),
        Some("200".into())
    );
    large.rule_count = 199;
    assert!(finding(&evaluate_status(&large), "PB-R28").is_none());
}

fn assert_rule_card_positive_negative(kind: &str, positive: FirewallRule, negative: FirewallRule) {
    let positive_evaluation = evaluate_status(&status_with_rules(vec![positive]));
    let positive_finding = finding(&positive_evaluation, kind)
        .unwrap_or_else(|| panic!("positive fixture must fire {kind}"));
    assert!(
        fact_text(positive_finding, "rule_id").is_some(),
        "{kind} must carry the rule editor key"
    );
    let negative_evaluation = evaluate_status(&status_with_rules(vec![negative]));
    assert!(
        finding(&negative_evaluation, kind).is_none(),
        "negative fixture must not fire {kind}"
    );
}

#[test]
fn batch2_rule_lifetime_and_traffic_hygiene_cases() {
    let mut disabled_with_hits = rule("disabled-with-hits");
    disabled_with_hits.enabled = false;
    disabled_with_hits.hit_count = 4;
    disabled_with_hits.created_unix_ms = NOW_U64 - DISABLED_RULE_WITH_TRAFFIC_MIN_AGE_MS as u64;
    let mut enabled_with_hits = disabled_with_hits.clone();
    enabled_with_hits.id = "enabled-with-hits".into();
    enabled_with_hits.enabled = true;
    assert_rule_card_positive_negative("PB-R29", disabled_with_hits, enabled_with_hits);

    let mut long_temporary = rule("long-temporary");
    long_temporary.lifetime = RuleLifetime::Timed {
        seconds: VERY_LONG_TEMPORARY_RULE_SECONDS as u64 + 1,
    };
    let mut boundary_temporary = long_temporary.clone();
    boundary_temporary.id = "boundary-temporary".into();
    boundary_temporary.lifetime = RuleLifetime::Timed {
        seconds: VERY_LONG_TEMPORARY_RULE_SECONDS as u64,
    };
    assert_rule_card_positive_negative("PB-R38", long_temporary, boundary_temporary);

    let mut until_reboot = rule("until-reboot-inbound");
    until_reboot.direction = RuleDirection::Inbound;
    until_reboot.lifetime = RuleLifetime::UntilReboot;
    let mut permanent_inbound = until_reboot.clone();
    permanent_inbound.id = "permanent-inbound".into();
    permanent_inbound.lifetime = RuleLifetime::Permanent;
    assert_rule_card_positive_negative("PB-R39", until_reboot, permanent_inbound);

    let mut old_once = rule("old-once");
    old_once.lifetime = RuleLifetime::Once;
    old_once.created_unix_ms = NOW_U64 - OLD_ONCE_RULE_MIN_AGE_MS as u64;
    old_once.hit_count = 0;
    old_once.lifetime_hit_baseline = 0;
    let mut consumed_once = old_once.clone();
    consumed_once.id = "consumed-once".into();
    consumed_once.hit_count = 1;
    assert_rule_card_positive_negative("PB-R40", old_once, consumed_once);
}

#[test]
fn batch2_rule_scope_application_and_note_hygiene_cases() {
    let mut inbound_no_note = rule("inbound-no-note");
    inbound_no_note.direction = RuleDirection::Inbound;
    inbound_no_note.note.clear();
    inbound_no_note.created_unix_ms = NOW_U64 - RULE_WITHOUT_NOTE_MIN_AGE_MS as u64;
    let mut inbound_with_note = inbound_no_note.clone();
    inbound_with_note.id = "inbound-with-note".into();
    inbound_with_note.note = "documented".into();
    assert_rule_card_positive_negative("PB-R30", inbound_no_note, inbound_with_note);

    let mut unpinned_program = rule("unpinned-program");
    unpinned_program.program = Some("/usr/bin/example".into());
    unpinned_program.program_sha256 = None;
    let mut pinned_program = unpinned_program.clone();
    pinned_program.id = "pinned-program".into();
    pinned_program.program_sha256 = Some("a".repeat(64));
    assert_rule_card_positive_negative("PB-R31", unpinned_program, pinned_program);

    let mut unpinned_script = rule("unpinned-script");
    unpinned_script.program = Some("/usr/bin/python3".into());
    unpinned_script.program_sha256 = Some("b".repeat(64));
    unpinned_script.program_script = Some("/home/user/script.py".into());
    unpinned_script.program_script_sha256 = None;
    let mut pinned_script = unpinned_script.clone();
    pinned_script.id = "pinned-script".into();
    pinned_script.program_script_sha256 = Some("c".repeat(64));
    assert_rule_card_positive_negative("PB-R32", unpinned_script, pinned_script);

    let mut broad_prompt = rule("broad-prompt");
    broad_prompt.action = RuleAction::Prompt;
    broad_prompt.remote_host = None;
    broad_prompt.remote_ports.clear();
    broad_prompt.remote_port = None;
    let mut narrow_prompt = broad_prompt.clone();
    narrow_prompt.id = "narrow-prompt".into();
    narrow_prompt.remote_host = Some("example.com".into());
    assert_rule_card_positive_negative("PB-R33", broad_prompt, narrow_prompt);

    let mut broad_reject = rule("broad-reject");
    broad_reject.action = RuleAction::Reject;
    broad_reject.remote_ports = vec![PortRange {
        start: 1,
        end: 1000,
    }];
    let mut narrower_reject = broad_reject.clone();
    narrower_reject.id = "narrower-reject".into();
    narrower_reject.remote_ports = vec![PortRange { start: 1, end: 999 }];
    assert_rule_card_positive_negative("PB-R34", broad_reject, narrower_reject);
    let mut unrestricted_reject = rule("unrestricted-reject");
    unrestricted_reject.action = RuleAction::Reject;
    unrestricted_reject.remote_host = None;
    unrestricted_reject.remote_ports.clear();
    unrestricted_reject.remote_port = None;
    let unrestricted_evaluation = evaluate_status(&status_with_rules(vec![unrestricted_reject]));
    let unrestricted_finding = finding(&unrestricted_evaluation, "PB-R34")
        .expect("an unrestricted reject covers every port");
    assert_eq!(
        fact_text(unrestricted_finding, "port_range"),
        Some("all ports".into())
    );

    let mut many_inbound_ports = rule("many-inbound-ports");
    many_inbound_ports.direction = RuleDirection::Inbound;
    many_inbound_ports.remote_ports = vec![PortRange { start: 1, end: 100 }];
    let mut fewer_inbound_ports = many_inbound_ports.clone();
    fewer_inbound_ports.id = "fewer-inbound-ports".into();
    fewer_inbound_ports.remote_ports = vec![PortRange { start: 1, end: 99 }];
    assert_rule_card_positive_negative("PB-R35", many_inbound_ports, fewer_inbound_ports);
    let mut unrestricted_inbound = rule("unrestricted-inbound-allow");
    unrestricted_inbound.direction = RuleDirection::Inbound;
    unrestricted_inbound.remote_host = None;
    unrestricted_inbound.remote_ports.clear();
    unrestricted_inbound.remote_port = None;
    let unrestricted_inbound_evaluation =
        evaluate_status(&status_with_rules(vec![unrestricted_inbound]));
    let unrestricted_inbound_finding = finding(&unrestricted_inbound_evaluation, "PB-R35")
        .expect("an unrestricted inbound allow covers every port");
    assert_eq!(
        fact_text(unrestricted_inbound_finding, "inbound_open_port_count"),
        Some("65535".into())
    );

    let mut every_protocol = rule("every-protocol-inbound");
    every_protocol.direction = RuleDirection::Inbound;
    every_protocol.protocol = None;
    let mut tcp_only = every_protocol.clone();
    tcp_only.id = "tcp-only-inbound".into();
    tcp_only.protocol = Some("tcp".into());
    assert_rule_card_positive_negative("PB-R36", every_protocol, tcp_only);

    let mut every_user = rule("every-user-outbound");
    every_user.direction = RuleDirection::Outbound;
    every_user.user = None;
    let mut one_user = every_user.clone();
    one_user.id = "one-user-outbound".into();
    one_user.user = Some("alice".into());
    assert_rule_card_positive_negative("PB-R37", every_user, one_user);
}

#[test]
fn batch2_rule_group_hygiene_positive_negative_and_complete_inventory_gate() {
    let member = rule("member-in-disabled-group");
    let mut disabled_group_status = status_with_rules(vec![member.clone()]);
    disabled_group_status.rule_groups[0].enabled = false;
    let disabled_evaluation = evaluate_status(&disabled_group_status);
    let in_disabled =
        finding(&disabled_evaluation, "PB-R41").expect("enabled rule in disabled group fires");
    assert_eq!(fact_text(in_disabled, "group"), Some("User rules".into()));
    assert!(
        finding(&evaluate_status(&status_with_rules(vec![member])), "PB-R41").is_none(),
        "the enabled-group negative case does not fire"
    );

    let empty_status = status_with_rules(Vec::new());
    let empty_evaluation = evaluate_status(&empty_status);
    let empty_group = finding(&empty_evaluation, "PB-R42").expect("empty custom group fires");
    assert_eq!(fact_text(empty_group, "group"), Some("User rules".into()));

    let mut built_in_empty = status_with_rules(Vec::new());
    built_in_empty.rule_groups[0].built_in = true;
    assert!(
        finding(&evaluate_status(&built_in_empty), "PB-R42").is_none(),
        "built-in empty groups are explicitly excluded"
    );

    let rules = (0..5)
        .map(|index| {
            let mut item = rule(&format!("busy-{index}"));
            item.remote_host = Some(format!("busy{index}.example"));
            item
        })
        .collect::<Vec<_>>();
    let busy_evaluation = evaluate_status(&status_with_rules(rules));
    let busy = finding(&busy_evaluation, "PB-R43").expect("five undocumented members fire");
    assert_eq!(fact_text(busy, "group_rule_count"), Some("5".into()));

    let mut documented_status = status_with_rules(
        (0..5)
            .map(|index| {
                let mut item = rule(&format!("documented-busy-{index}"));
                item.remote_host = Some(format!("documented{index}.example"));
                item
            })
            .collect(),
    );
    documented_status.rule_groups[0].note = "documented group".into();
    assert!(
        finding(&evaluate_status(&documented_status), "PB-R43").is_none(),
        "a group note suppresses the busy-group card"
    );

    let truncated_status = status_with_rules(
        (0..5)
            .map(|index| {
                let mut item = rule(&format!("truncated-busy-{index}"));
                item.remote_host = Some(format!("truncated-busy{index}.example"));
                item
            })
            .collect(),
    );
    let mut snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(&truncated_status),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    let truncated_key =
        FactKey::new("firewall.status.rule_rows_truncated").expect("valid truncation fact key");
    for fact in &mut snapshot.facts {
        if fact.key == truncated_key {
            fact.value = FactValue::Integer(1);
        }
    }
    let truncated = evaluate_rules_policy(&snapshot, RulesPolicyContext::default());
    assert!(
        finding(&truncated, "PB-R43").is_some(),
        "five collected members are a valid lower bound even when the remaining rule rows are truncated"
    );
}

fn forwarded_rule(id: &str) -> ForwardedDeviceRule {
    ForwardedDeviceRule {
        id: id.into(),
        device_ref: "device-ref".into(),
        label: "Test device".into(),
        device_mac: None,
        device_ips: vec!["192.168.1.20".into()],
        match_by: ForwardedDeviceMatchBy::Ip,
        direction: ForwardedDeviceRuleDirection::From,
        action: ForwardedDeviceRuleAction::Allow,
        destination: Some("192.0.2.0/24".into()),
        protocol: Some("tcp".into()),
        remote_ports: vec![PortRange::single(443)],
        expiry: ForwardedDeviceRuleExpiry::Never,
        enabled: true,
        created_unix_ms: NOW_U64 - 40 * 24 * 60 * 60 * 1000,
        note: "documented".into(),
        hit_count: 1,
        ..ForwardedDeviceRule::default()
    }
}

fn forwarded_evaluation(rules: Vec<ForwardedDeviceRule>) -> RulesPolicyEvaluation {
    evaluate_status(&forwarded_status(rules))
}

fn assert_forwarded_rule_card(
    kind: &str,
    positive: ForwardedDeviceRule,
    negative: ForwardedDeviceRule,
) {
    let positive_evaluation = forwarded_evaluation(vec![positive]);
    let positive_finding = finding(&positive_evaluation, kind)
        .unwrap_or_else(|| panic!("positive forwarded fixture must fire {kind}"));
    assert!(
        fact_text(positive_finding, "address").is_some_and(|value| !value.is_empty()),
        "{kind} must carry the required forwarded-rule address prefill"
    );
    assert!(
        finding(&forwarded_evaluation(vec![negative]), kind).is_none(),
        "negative forwarded fixture must not fire {kind}"
    );
}

#[test]
fn batch2_forwarded_rule_scope_note_and_use_hygiene_cases() {
    let mut unlimited = forwarded_rule("unlimited-forwarded");
    unlimited.destination = None;
    unlimited.remote_ports.clear();
    let limited = forwarded_rule("limited-forwarded");
    assert_forwarded_rule_card("PB-R44", unlimited, limited);

    let mut both_directions = forwarded_rule("both-directions-forwarded");
    both_directions.direction = ForwardedDeviceRuleDirection::Both;
    both_directions.remote_ports.clear();
    let one_direction = forwarded_rule("one-direction-forwarded");
    assert_forwarded_rule_card("PB-R45", both_directions, one_direction);

    let mut without_note = forwarded_rule("forwarded-without-note");
    without_note.note.clear();
    let with_note = forwarded_rule("forwarded-with-note");
    assert_forwarded_rule_card("PB-R46", without_note, with_note);

    let mut unused = forwarded_rule("unused-forwarded");
    unused.hit_count = 0;
    unused.created_unix_ms = NOW_U64 - UNUSED_FORWARDED_RULE_MIN_AGE_MS as u64;
    let used = forwarded_rule("used-forwarded");
    assert_forwarded_rule_card("PB-R47", unused, used);
}

fn inventory_device(ip: &str, mac: &str, vendor: &str) -> NetworkDevice {
    NetworkDevice {
        id: format!("mac:{mac}"),
        ipv4_addresses: vec![ip.into()],
        mac: mac.into(),
        vendor: vendor.into(),
        hostname: "device.lan".into(),
        first_seen: NOW / 1000 - 10_000,
        last_seen: NOW / 1000,
        online: true,
        ..NetworkDevice::default()
    }
}

fn inventory(devices: Vec<NetworkDevice>) -> NetworkInventory {
    let observed_ids = devices.iter().map(|device| device.id.clone()).collect();
    NetworkInventory {
        devices,
        observed_ids,
        ..NetworkInventory::default()
    }
}

fn evaluate_status_with_inventory(
    status: &FirewallDaemonStatus,
    network_inventory: &NetworkInventory,
) -> RulesPolicyEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(status),
            network_inventory: Some(network_inventory),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_rules_policy(&snapshot, RulesPolicyContext::default())
}

#[test]
fn batch2_forwarded_identity_positive_negative_and_platform_honesty() {
    let device = inventory_device("192.168.1.20", "02:00:00:00:10:01", "Example Vendor");
    let network_inventory = inventory(vec![device]);
    let mut status = forwarded_status(vec![forwarded_rule("ip-only-forwarded")]);
    status.backend = "linux-nftables".into();
    let evaluation = evaluate_status_with_inventory(&status, &network_inventory);
    let ip_only = finding(&evaluation, "PB-R48")
        .expect("IP-only Linux rule correlated with a MAC inventory row fires");
    assert_eq!(fact_text(ip_only, "mac"), Some("02:00:00:00:10:01".into()));

    let mut disabled_ip_rule = forwarded_rule("disabled-ip-only-forwarded");
    disabled_ip_rule.enabled = false;
    let mut disabled_ip_status = forwarded_status(vec![disabled_ip_rule]);
    disabled_ip_status.backend = "linux-nftables".into();
    assert!(
        finding(
            &evaluate_status_with_inventory(&disabled_ip_status, &network_inventory),
            "PB-R48"
        )
        .is_some(),
        "the approved card does not limit IP-identity hygiene to enabled rules"
    );

    let empty_inventory = inventory(Vec::new());
    assert!(
        finding(
            &evaluate_status_with_inventory(&status, &empty_inventory),
            "PB-R48"
        )
        .is_none(),
        "without inventory correlation there is no MAC upgrade evidence"
    );

    let mut unsupported = forwarded_status(vec![forwarded_rule("ip-only-forwarded")]);
    unsupported.backend = "windows-wfp".into();
    assert!(
        finding(
            &evaluate_status_with_inventory(&unsupported, &network_inventory),
            "PB-R48"
        )
        .is_none(),
        "platforms without MAC enforcement honestly do not offer the MAC upgrade"
    );

    let mut pinned_rule = forwarded_rule("pinned-forwarded");
    pinned_rule.match_by = ForwardedDeviceMatchBy::Mac;
    pinned_rule.device_mac = Some("02:00:00:00:10:01".into());
    let mut pinned_status = forwarded_status(vec![pinned_rule]);
    pinned_status.backend = "linux-nftables".into();
    assert!(
        finding(
            &evaluate_status_with_inventory(&pinned_status, &network_inventory),
            "PB-R48"
        )
        .is_none(),
        "an existing MAC pin is the negative case"
    );

    let private_mac = "02:00:00:00:10:02";
    let private_device = inventory_device("192.168.1.21", private_mac, "Private address");
    let private_inventory = inventory(vec![private_device]);
    let mut private_rule = forwarded_rule("private-mac-forwarded");
    private_rule.device_ips = vec!["192.168.1.21".into()];
    private_rule.match_by = ForwardedDeviceMatchBy::Mac;
    private_rule.device_mac = Some(private_mac.into());
    let mut private_status = forwarded_status(vec![private_rule]);
    private_status.backend = "linux-nftables".into();
    let private_evaluation = evaluate_status_with_inventory(&private_status, &private_inventory);
    let private =
        finding(&private_evaluation, "PB-R49").expect("private/randomized MAC evidence fires");
    assert_eq!(fact_text(private, "mac"), Some(private_mac.into()));

    let mut disabled_private_rule = forwarded_rule("disabled-private-mac-forwarded");
    disabled_private_rule.enabled = false;
    disabled_private_rule.device_ips = vec!["192.168.1.21".into()];
    disabled_private_rule.match_by = ForwardedDeviceMatchBy::Mac;
    disabled_private_rule.device_mac = Some(private_mac.into());
    let mut disabled_private_status = forwarded_status(vec![disabled_private_rule]);
    disabled_private_status.backend = "linux-nftables".into();
    assert!(
        finding(
            &evaluate_status_with_inventory(&disabled_private_status, &private_inventory),
            "PB-R49"
        )
        .is_some(),
        "the approved card does not limit randomized-MAC hygiene to enabled rules"
    );

    let stable_device = inventory_device("192.168.1.21", private_mac, "Example Vendor");
    let stable_inventory = inventory(vec![stable_device]);
    assert!(
        finding(
            &evaluate_status_with_inventory(&private_status, &stable_inventory),
            "PB-R49"
        )
        .is_none(),
        "meaningful non-private vendor evidence does not fire"
    );
}

#[test]
fn batch2_duplicate_forwarded_rules_exact_positive_and_shape_negative() {
    let first = forwarded_rule("duplicate-forwarded-first");
    let mut second = forwarded_rule("duplicate-forwarded-second");
    second.created_unix_ms = first.created_unix_ms + 1;
    let evaluation = forwarded_evaluation(vec![first, second]);
    let duplicate = finding(&evaluation, "PB-R50").expect("exact duplicate pair fires");
    assert_eq!(
        fact_text(duplicate, "other_rule_id"),
        Some("duplicate-forwarded-first".into())
    );
    assert!(fact_text(duplicate, "address").is_some());

    let first = forwarded_rule("unique-forwarded-first");
    let mut different = forwarded_rule("unique-forwarded-second");
    different.remote_ports = vec![PortRange::single(444)];
    assert!(
        finding(&forwarded_evaluation(vec![first, different]), "PB-R50").is_none(),
        "a different port shape is not an exact duplicate"
    );

    let first = forwarded_rule("disabled-duplicate-first");
    let mut disabled = forwarded_rule("disabled-duplicate-second");
    disabled.enabled = false;
    assert!(
        finding(&forwarded_evaluation(vec![first, disabled]), "PB-R50").is_none(),
        "a disabled duplicate does not fire"
    );
}

fn status_row(
    ts_ms: i64,
    source: StatusHistorySource,
    subject: &str,
    state: StatusHistoryState,
    reason: StatusReasonCode,
) -> StatusHistoryRow {
    StatusHistoryRow {
        ts_ms,
        source,
        subject: subject.into(),
        state,
        reason_code: reason,
        detail_int: None,
    }
}

fn evaluate_status_history_rows(
    rows: Vec<StatusHistoryRow>,
    uptime_ms: u64,
    sensitivity: AssistantSensitivity,
) -> RulesPolicyEvaluation {
    let history = status_history_snapshot_for_test(rows);
    let snapshot = collect_facts(
        FactCollectorInput {
            status_history: Some(&history),
            app_uptime_ms: Some(uptime_ms),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_rules_policy(
        &snapshot,
        RulesPolicyContext {
            sensitivity,
            ..RulesPolicyContext::default()
        },
    )
}

#[test]
fn r07_firewall_off_positive_boundary_missing_startup_and_sensitivity() {
    let row = |ts| {
        status_row(
            ts,
            StatusHistorySource::FirewallEnabled,
            "",
            StatusHistoryState::Off,
            StatusReasonCode::Observed,
        )
    };
    let evaluation = evaluate_status_history_rows(
        vec![row(NOW - FIREWALL_OFF_DURATION_MS)],
        120_000,
        AssistantSensitivity::Normal,
    );
    let fires = finding(&evaluation, "PB-R07").expect("exactly ten minutes off fires");
    assert!(fact_text(fires, "since").is_some());

    for (offset, uptime, sensitivity, label) in [
        (
            FIREWALL_OFF_DURATION_MS - 1,
            120_000,
            AssistantSensitivity::Normal,
            "one millisecond below the boundary does not fire",
        ),
        (
            FIREWALL_OFF_DURATION_MS,
            30_000,
            AssistantSensitivity::Normal,
            "the startup grace suppresses the finding",
        ),
        (
            FIREWALL_OFF_DURATION_MS,
            120_000,
            AssistantSensitivity::Low,
            "Low sensitivity doubles the off duration to twenty minutes",
        ),
    ] {
        assert!(
            finding(
                &evaluate_status_history_rows(vec![row(NOW - offset)], uptime, sensitivity),
                "PB-R07"
            )
            .is_none(),
            "{label}"
        );
    }

    let high = evaluate_status_history_rows(
        vec![row(NOW - FIREWALL_OFF_DURATION_MS / 2)],
        120_000,
        AssistantSensitivity::High,
    );
    assert!(
        finding(&high, "PB-R07").is_some(),
        "High sensitivity halves the off duration to five minutes"
    );
    assert!(
        finding(
            &evaluate_status_history_rows(Vec::new(), 120_000, AssistantSensitivity::Normal),
            "PB-R07"
        )
        .is_none(),
        "missing status-history facts do not guess a firewall-off duration"
    );
}

#[test]
fn r08_daemon_unreachable_positive_boundary_missing_startup_and_sensitivity() {
    let row = |ts| {
        status_row(
            ts,
            StatusHistorySource::DaemonReachable,
            "",
            StatusHistoryState::Fail,
            StatusReasonCode::IpcError,
        )
    };
    let evaluation = evaluate_status_history_rows(
        vec![row(NOW - DAEMON_UNREACHABLE_DURATION_MS)],
        120_000,
        AssistantSensitivity::Normal,
    );
    let fires = finding(&evaluation, "PB-R08").expect("exactly five minutes unreachable fires");
    assert!(fact_text(fires, "since").is_some());

    for (offset, uptime, sensitivity, label) in [
        (
            DAEMON_UNREACHABLE_DURATION_MS - 1,
            120_000,
            AssistantSensitivity::Normal,
            "one millisecond below the boundary does not fire",
        ),
        (
            DAEMON_UNREACHABLE_DURATION_MS,
            SERVICE_CONNECT_STARTUP_GRACE_MS as u64 - 1,
            AssistantSensitivity::Normal,
            "the card's first-thirty-seconds service-connect grace suppresses it",
        ),
        (
            DAEMON_UNREACHABLE_DURATION_MS,
            120_000,
            AssistantSensitivity::Low,
            "Low sensitivity doubles the unreachable duration to ten minutes",
        ),
    ] {
        assert!(
            finding(
                &evaluate_status_history_rows(vec![row(NOW - offset)], uptime, sensitivity),
                "PB-R08"
            )
            .is_none(),
            "{label}"
        );
    }

    let high = evaluate_status_history_rows(
        vec![row(NOW - DAEMON_UNREACHABLE_DURATION_MS / 2)],
        120_000,
        AssistantSensitivity::High,
    );
    assert!(
        finding(&high, "PB-R08").is_some(),
        "High sensitivity halves the unreachable duration"
    );
    assert!(
        finding(
            &evaluate_status_history_rows(Vec::new(), 120_000, AssistantSensitivity::Normal),
            "PB-R08"
        )
        .is_none(),
        "missing daemon status history does not guess unreachability"
    );
}

#[test]
fn r09_rule_expiry_positive_boundary_missing_and_sensitivity_window() {
    let row = |id: &str, ts| {
        status_row(
            ts,
            StatusHistorySource::RuleExpiry,
            id,
            StatusHistoryState::Expired,
            StatusReasonCode::LifetimeExpired,
        )
    };
    let evaluation = evaluate_status_history_rows(
        vec![row("temporary-browser", NOW)],
        120_000,
        AssistantSensitivity::Normal,
    );
    let fires = finding(&evaluation, "PB-R09").expect("a rule expiring now fires");
    assert_eq!(fact_text(fires, "count"), Some("1".into()));

    for (ts, sensitivity, label) in [
        (
            NOW - RULE_EXPIRY_WINDOW_MS - 1,
            AssistantSensitivity::Normal,
            "one millisecond outside the normal 24 hour window does not fire",
        ),
        (
            NOW - RULE_EXPIRY_WINDOW_MS,
            AssistantSensitivity::Low,
            "Low sensitivity narrows the recency window to twelve hours",
        ),
    ] {
        assert!(
            finding(
                &evaluate_status_history_rows(
                    vec![row("temporary-browser", ts)],
                    120_000,
                    sensitivity
                ),
                "PB-R09"
            )
            .is_none(),
            "{label}"
        );
    }

    for (ts, sensitivity, label) in [
        (
            NOW - RULE_EXPIRY_WINDOW_MS,
            AssistantSensitivity::Normal,
            "exactly twenty-four hours is inside the boundary",
        ),
        (
            NOW - RULE_EXPIRY_WINDOW_MS - 1,
            AssistantSensitivity::High,
            "High sensitivity widens the recency window to forty-eight hours",
        ),
    ] {
        assert!(
            finding(
                &evaluate_status_history_rows(
                    vec![row("temporary-browser", ts)],
                    120_000,
                    sensitivity
                ),
                "PB-R09"
            )
            .is_some(),
            "{label}"
        );
    }
    assert!(
        finding(
            &evaluate_status_history_rows(Vec::new(), 120_000, AssistantSensitivity::Normal),
            "PB-R09"
        )
        .is_none(),
        "missing expiry history does not invent expired rules"
    );
}

#[test]
fn r09_expiry_set_subject_is_canonical_independent_of_recency_order() {
    let row = |id: &str, ts| {
        status_row(
            ts,
            StatusHistorySource::RuleExpiry,
            id,
            StatusHistoryState::Expired,
            StatusReasonCode::LifetimeExpired,
        )
    };
    let first = evaluate_status_history_rows(
        vec![row("rule-a", NOW - 2_000), row("rule-b", NOW - 1_000)],
        120_000,
        AssistantSensitivity::Normal,
    );
    let second = evaluate_status_history_rows(
        vec![row("rule-a", NOW - 1_000), row("rule-b", NOW - 2_000)],
        120_000,
        AssistantSensitivity::Normal,
    );
    let first = finding(&first, "PB-R09").expect("first expiry set fires");
    let second = finding(&second, "PB-R09").expect("second expiry set fires");
    assert_eq!(
        first.subject.id, second.subject.id,
        "the same expiry set keeps one dismissal identity regardless of event-time ordering"
    );
}

fn evaluate_status_with_program_states(
    status: &FirewallDaemonStatus,
    states: Vec<(&str, crate::assistant::ProgramFileState)>,
    sensitivity: AssistantSensitivity,
) -> RulesPolicyEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(status),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    let report = crate::assistant::ProgramPathCheckReport {
        results: states
            .into_iter()
            .map(|(path, state)| (path.to_string(), state))
            .collect(),
        candidate_path_count: 1,
        checked_path_count: 1,
        ..crate::assistant::ProgramPathCheckReport::default()
    };
    let mut facts = snapshot.facts.clone();
    crate::assistant::append_program_file_facts(
        &mut facts,
        &status.rules,
        &report,
        UnixMillis(NOW),
    );
    let snapshot = FactSnapshot::new(
        snapshot.collected_at,
        facts,
        snapshot.unavailable_sources.clone(),
    );
    evaluate_rules_policy(
        &snapshot,
        RulesPolicyContext {
            sensitivity,
            ..RulesPolicyContext::default()
        },
    )
}

#[test]
fn r14_missing_program_positive_negative_missing_fact_and_sensitivity_matrix() {
    let path = "/opt/dt23-missing-app".to_string();
    let mut missing = rule("missing-program");
    missing.program = Some(path.clone());
    let status = status_with_rules(vec![missing]);
    let evaluation = evaluate_status_with_program_states(
        &status,
        vec![(path.as_str(), crate::assistant::ProgramFileState::NotFound)],
        AssistantSensitivity::Normal,
    );
    let r14 = finding(&evaluation, "PB-R14").expect("clean fixed-local not-found fires");
    assert_eq!(r14.severity, Severity::Low);
    assert_eq!(r14.subject.id, "missing-program");
    assert_eq!(fact_text(r14, "rule_name"), Some("missing-program".into()));
    assert_eq!(fact_text(r14, "app_path"), Some(path.clone()));

    for state in [
        crate::assistant::ProgramFileState::Present,
        crate::assistant::ProgramFileState::PermissionDenied,
        crate::assistant::ProgramFileState::Unknown,
        crate::assistant::ProgramFileState::ExcludedStorage,
    ] {
        assert!(
            finding(
                &evaluate_status_with_program_states(
                    &status,
                    vec![(path.as_str(), state)],
                    AssistantSensitivity::Normal,
                ),
                "PB-R14"
            )
            .is_none(),
            "{state:?} is not positive missing-program evidence"
        );
    }

    for sensitivity in [
        AssistantSensitivity::Low,
        AssistantSensitivity::Normal,
        AssistantSensitivity::High,
    ] {
        assert!(
            finding(
                &evaluate_status_with_program_states(
                    &status,
                    vec![(path.as_str(), crate::assistant::ProgramFileState::NotFound)],
                    sensitivity,
                ),
                "PB-R14"
            )
            .is_some(),
            "R14 has no numeric threshold, so sensitivity must not change exact filesystem evidence"
        );
    }

    let unchecked = evaluate_status(&status);
    assert!(
        finding(&unchecked, "PB-R14").is_none(),
        "without review-worker filesystem facts the evaluator remains unavailable rather than guessing"
    );
}

#[test]
fn deferred_inventory_contains_exactly_the_fact_blocked_rule_cards() {
    let deferred = deferred_rules_policy_cards();
    assert_eq!(deferred.len(), 1);
    assert_eq!(
        deferred
            .iter()
            .map(|card| card.playbook_id.as_str())
            .collect::<Vec<_>>(),
        vec!["PB-R16"]
    );
    assert!(deferred.iter().all(|card| !card.missing_facts.is_empty()));
}
