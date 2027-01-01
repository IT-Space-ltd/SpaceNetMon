//! COV06 lightweight Gherkin-mapped DNS filtering behaviour tests.

#[path = "../../../tests/support/gherkin.rs"]
mod gherkin;

use snm_core::filter::{
    CompiledDomainIndex, DomainFilterRule, DomainPatternKind, DomainVerdict, FilterRuleAction,
    FilterRuleOrigin,
};
use snm_dns::resolver::FilterRuntime;

const FILE: &str = "tests/features/adblock_decisions.feature";

fn scenario(name: &str) {
    let scenario = gherkin::scenario(FILE, name);
    assert!(scenario.steps.len() >= 3);
}

fn rule(
    name: &str,
    action: FilterRuleAction,
    origin: FilterRuleOrigin,
    list_id: u32,
    line: u32,
) -> DomainFilterRule {
    DomainFilterRule {
        name: name.into(),
        kind: DomainPatternKind::DomainSuffix,
        action,
        origin,
        list_id,
        line,
    }
}

#[test]
fn feature_file_matches_registered_scenarios() {
    gherkin::assert_exact_scenarios(
        FILE,
        &[
            "A blocked name also covers its subaddresses",
            "A personal exception wins over a blocking subscription entry",
            "Pausing ad blocking does not pause threat protection",
        ],
    );
}

#[test]
fn a_blocked_name_also_covers_its_subaddresses() {
    const NAME: &str = "A blocked name also covers its subaddresses";
    scenario(NAME);

    let rules = vec![rule(
        "blocked.example",
        FilterRuleAction::Block,
        FilterRuleOrigin::Subscription,
        7,
        42,
    )];
    let runtime = FilterRuntime::new(CompiledDomainIndex::compile(&rules));
    let verdict = runtime.protection_verdict_normalized("www.blocked.example");
    let DomainVerdict::Block(matched) = verdict else {
        panic!("subaddress must be blocked: {verdict:?}");
    };
    assert_eq!(matched.pattern("www.blocked.example"), "blocked.example");
    assert_eq!((matched.list_id, matched.line), (7, 42));
}

#[test]
fn a_personal_exception_wins_over_a_blocking_subscription_entry() {
    const NAME: &str = "A personal exception wins over a blocking subscription entry";
    scenario(NAME);

    let rules = vec![
        rule(
            "blocked.example",
            FilterRuleAction::Block,
            FilterRuleOrigin::Subscription,
            7,
            42,
        ),
        rule(
            "blocked.example",
            FilterRuleAction::Allow,
            FilterRuleOrigin::Personal,
            0,
            1,
        ),
    ];
    let runtime = FilterRuntime::new(CompiledDomainIndex::compile(&rules));
    let verdict = runtime.protection_verdict_normalized("blocked.example");
    let DomainVerdict::Allow(matched) = verdict else {
        panic!("personal exception must allow the request: {verdict:?}");
    };
    assert_eq!(matched.origin, FilterRuleOrigin::Personal);
    assert_eq!(matched.pattern("blocked.example"), "blocked.example");
}

#[test]
fn pausing_ad_blocking_does_not_pause_threat_protection() {
    const NAME: &str = "Pausing ad blocking does not pause threat protection";
    scenario(NAME);

    let adblock_rules = vec![rule(
        "ads.example",
        FilterRuleAction::Block,
        FilterRuleOrigin::Subscription,
        7,
        42,
    )];
    let threat_rules = vec![rule(
        "bad.example",
        FilterRuleAction::Block,
        FilterRuleOrigin::ThreatIntel,
        9,
        1,
    )];
    let runtime = FilterRuntime::new(CompiledDomainIndex::compile(&adblock_rules));
    runtime.replace_threat_index(CompiledDomainIndex::compile(&threat_rules));
    assert!(
        runtime
            .protection_verdict_normalized("ads.example")
            .is_blocked()
    );
    assert!(
        runtime
            .protection_verdict_normalized("bad.example")
            .is_blocked()
    );

    runtime.pause_until(u64::MAX);
    assert_eq!(
        runtime.protection_verdict_normalized("ads.example"),
        DomainVerdict::Forward
    );
    let threat = runtime.protection_verdict_normalized("bad.example");
    let DomainVerdict::Block(matched) = threat else {
        panic!("threat protection must remain blocked while ads are paused: {threat:?}");
    };
    assert_eq!(matched.origin, FilterRuleOrigin::ThreatIntel);
}
