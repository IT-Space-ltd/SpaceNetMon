use super::*;
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestRng, TestRunner};

fn compile(lines: &str) -> CompiledDomainIndex {
    let parsed = parse_filter_list(lines, 7, FilterRuleOrigin::Subscription);
    CompiledDomainIndex::compile(&parsed.domain_rules)
}

#[test]
fn plain_and_adblock_domain_rules_match_subdomains() {
    let index = compile("example.com\n||tracking.test^\n*.wild.test\n");
    assert!(index.decide("example.com").unwrap().is_blocked());
    assert!(index.decide("www.example.com").unwrap().is_blocked());
    assert!(index.decide("a.tracking.test").unwrap().is_blocked());
    assert!(index.decide("x.y.wild.test").unwrap().is_blocked());
    assert!(!index.decide("notexample.com").unwrap().is_blocked());
}

#[test]
fn hosts_file_entries_are_exact_only() {
    let parsed = parse_filter_list(
        "0.0.0.0 exact.test\n127.0.0.1 exact2.test\n",
        1,
        FilterRuleOrigin::Subscription,
    );
    assert_eq!(parsed.domain_rules.len(), 2);
    let index = CompiledDomainIndex::compile(&parsed.domain_rules);
    assert!(index.decide("exact.test").unwrap().is_blocked());
    assert!(!index.decide("www.exact.test").unwrap().is_blocked());
}

#[test]
fn precedence_is_safety_personal_allow_personal_block_exception_then_lists() {
    let parsed = parse_filter_list(
        "bad.test\n@@||exception.test^\n",
        9,
        FilterRuleOrigin::Subscription,
    );
    let mut rules = parsed.domain_rules;
    rules.push(DomainFilterRule {
        name: "bad.test".into(),
        kind: DomainPatternKind::DomainSuffix,
        action: FilterRuleAction::Block,
        origin: FilterRuleOrigin::Personal,
        list_id: 1,
        line: 1,
    });
    rules.push(DomainFilterRule {
        name: "bad.test".into(),
        kind: DomainPatternKind::DomainSuffix,
        action: FilterRuleAction::Allow,
        origin: FilterRuleOrigin::Personal,
        list_id: 2,
        line: 1,
    });
    rules.push(DomainFilterRule {
        name: "bad.test".into(),
        kind: DomainPatternKind::DomainSuffix,
        action: FilterRuleAction::Allow,
        origin: FilterRuleOrigin::Safety,
        list_id: 0,
        line: 1,
    });
    let index = CompiledDomainIndex::compile(&rules);
    assert!(matches!(
        index.decide("bad.test").unwrap(),
        DomainDecision::Allow(DomainMatch {
            origin: FilterRuleOrigin::Safety,
            ..
        })
    ));
    assert!(matches!(
        index.decide("sub.exception.test").unwrap(),
        DomainDecision::Allow(_)
    ));
}

#[test]
fn underscore_names_and_network_entries_are_accepted() {
    let parsed = parse_filter_list(
        "under_score.test\n192.0.2.10\n2001:db8::/32\n/regex/unsupported\n",
        1,
        FilterRuleOrigin::Subscription,
    );
    assert_eq!(parsed.domain_rules.len(), 1);
    assert_eq!(parsed.network_rules.len(), 2);
    assert_eq!(parsed.unsupported_lines, 1);
}

#[test]
fn redundant_child_exact_entries_are_dropped() {
    let rules = vec![
        DomainFilterRule {
            name: "test".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Block,
            origin: FilterRuleOrigin::Subscription,
            list_id: 1,
            line: 1,
        },
        DomainFilterRule {
            name: "exact.test".into(),
            kind: DomainPatternKind::ExactHost,
            action: FilterRuleAction::Block,
            origin: FilterRuleOrigin::Subscription,
            list_id: 2,
            line: 2,
        },
    ];
    let index = CompiledDomainIndex::compile(&rules);
    let DomainDecision::Block(m) = index.decide("exact.test").unwrap() else {
        panic!("expected block");
    };
    assert_eq!(m.kind, DomainPatternKind::DomainSuffix);
    assert_eq!(m.list_id, 1);
    assert_eq!(index.redundant_rule_count, 1);
}

#[test]
fn unicode_bom_crlf_and_single_label_list_entries_are_normalized() {
    let parsed = parse_filter_list(
        "\u{feff}b\u{e4}d.example\r\nlocalhost\r\n||xn--bcher-kva.example^\r\n",
        1,
        FilterRuleOrigin::Subscription,
    );
    assert_eq!(parsed.domain_rules.len(), 2);
    assert_eq!(parsed.unsupported_lines, 1);
    let index = CompiledDomainIndex::compile(&parsed.domain_rules);
    assert!(
        index
            .decide("www.xn--bcher-kva.example")
            .unwrap()
            .is_blocked()
    );
    assert!(index.decide("b\u{e4}d.example").unwrap().is_blocked());
}

#[test]
fn network_ranges_are_merged_and_binary_searchable() {
    let parsed = parse_filter_list(
        "192.0.2.0/25\n192.0.2.128/25\n198.51.100.10\n2001:db8::/126\n",
        1,
        FilterRuleOrigin::Subscription,
    );
    let index = CompiledNetworkIndex::compile(&parsed.network_rules);
    assert_eq!(index.source_rule_count, 4);
    assert!(index.contains_blocked("192.0.2.10".parse().unwrap()));
    assert!(index.contains_blocked("192.0.2.200".parse().unwrap()));
    assert!(index.contains_blocked("2001:db8::3".parse().unwrap()));
    assert!(!index.contains_blocked("192.0.3.1".parse().unwrap()));
    assert!(!index.contains_blocked("2001:db8::4".parse().unwrap()));
    assert_eq!(index.interval_count(), 3);
}

#[test]
fn mapped_compiled_index_roundtrips_and_matches_memory_decisions() {
    let parsed = parse_filter_list(
        "example.com\n||tracking.test^\n*.wild.test\n0.0.0.0 exact-only.test\n@@||allow.example.com^\nunder_score.test\n",
        7,
        FilterRuleOrigin::Subscription,
    );
    let memory = CompiledDomainIndex::compile(&parsed.domain_rules);
    let directory = std::env::temp_dir().join(format!(
        "snm-mapped-index-test-{}-{}",
        std::process::id(),
        now_unix_ms_for_test()
    ));
    let (mapped, artifact) = CompiledDomainIndex::compile_mapped_with_fingerprint(
        &parsed.domain_rules,
        &directory,
        0x5a5a,
    )
    .expect("mapped compile");
    assert!(artifact.exists());
    assert_eq!(
        CompiledDomainIndex::mapped_index_fingerprint(&artifact).unwrap(),
        0x5a5a
    );
    assert_eq!(mapped.domain_rule_count, memory.domain_rule_count);
    assert_eq!(mapped.redundant_rule_count, memory.redundant_rule_count);
    for name in [
        "example.com",
        "www.example.com",
        "deep.tracking.test",
        "wild.test",
        "x.y.wild.test",
        "exact-only.test",
        "www.exact-only.test",
        "sub.allow.example.com",
        "under_score.test",
        "unrelated.test",
    ] {
        assert_eq!(
            mapped.decide(name),
            memory.decide(name),
            "mapped/memory mismatch for {name}"
        );
    }
    let reopened = CompiledDomainIndex::open_mapped_with_fingerprint(&artifact, 0x5a5a)
        .expect("fingerprinted open")
        .expect("matching fingerprint");
    assert_eq!(
        reopened.decide("www.example.com"),
        memory.decide("www.example.com")
    );
    assert!(
        CompiledDomainIndex::open_mapped_with_fingerprint(&artifact, 0x5a5b)
            .expect("mismatched fingerprint open")
            .is_none()
    );
    let _ = std::fs::remove_file(&artifact);
    let _ = std::fs::remove_dir(&directory);
}

fn now_unix_ms_for_test() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn reference_suffix_match(name: &str, suffix: &str) -> bool {
    name == suffix
        || (name.len() > suffix.len()
            && name.ends_with(suffix)
            && name.as_bytes()[name.len() - suffix.len() - 1] == b'.')
}

fn base36_test_label(mut value: u64, width: usize) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut out = vec![b'0'; width];
    for index in (0..width).rev() {
        out[index] = DIGITS[(value % 36) as usize];
        value /= 36;
    }
    String::from_utf8(out).unwrap()
}

#[test]
fn reference_cross_check_for_one_million_generated_names() {
    let parsed = parse_filter_list(
        "example.com\n||tracking.test^\n*.wild.test\n0.0.0.0 exact-only.test\nunder_score.test\n",
        3,
        FilterRuleOrigin::Subscription,
    );
    let index = CompiledDomainIndex::compile(&parsed.domain_rules);
    let suffixes = [
        "example.com",
        "tracking.test",
        "wild.test",
        "under_score.test",
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut expected_hits = 0usize;
    let mut expected_misses = 0usize;
    for case in 0..1_000_000u32 {
        // SplitMix-style deterministic pseudo-randomness keeps the million-name
        // corpus reproducible without adding a random-seed dependency or test
        // input file.
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut random = state;
        random = (random ^ (random >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        random = (random ^ (random >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        random ^= random >> 31;
        let label = base36_test_label(random, 8);
        let name = match random % 10 {
            0 => format!("{label}.example.com"),
            1 => format!("deep.{label}.tracking.test"),
            2 => format!("x.{label}.wild.test"),
            3 if case.is_multiple_of(97) => "exact-only.test".to_string(),
            4 => format!("{label}.under_score.test"),
            5 => format!("www.{label}.invalid"),
            6 => format!("{label}.notexample.com"),
            7 => format!("{label}.example.com.evil.test"),
            8 => format!("bad{label}example.com"),
            _ => format!("{label}.other.test"),
        };
        let expected = suffixes
            .iter()
            .any(|suffix| reference_suffix_match(&name, suffix))
            || name == "exact-only.test";
        if expected {
            expected_hits += 1;
        } else {
            expected_misses += 1;
        }
        assert_eq!(
            index.verdict_normalized(&name).is_blocked(),
            expected,
            "reference mismatch for {name}"
        );
    }
    assert!(expected_hits > 300_000);
    assert!(expected_misses > 300_000);
}

fn deterministic_proptest_runner(cases: u32) -> TestRunner {
    // Keep the corpus deterministic and bounded inside the project's
    // serialized 4 GiB verification environment.
    let config = ProptestConfig {
        cases,
        max_shrink_iters: 0,
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    let algorithm = config.rng_algorithm;
    TestRunner::new_with_rng(config, TestRng::deterministic_rng(algorithm))
}

#[test]
fn parser_fuzz_generated_text_never_panics_and_keeps_counts_bounded() {
    let mut runner = deterministic_proptest_runner(256);
    let strategy = proptest::collection::vec(proptest::char::any(), 0..1024);
    runner
        .run(&strategy, |chars| {
            let input = chars.into_iter().collect::<String>();
            let parsed = parse_filter_list(&input, 77, FilterRuleOrigin::Subscription);
            // A hosts-file row can account one unsupported token per host, while
            // ordinary rows account at most one unsupported line. These loose
            // bounds catch count corruption without encoding arbitrary input
            // classification twice.
            let token_bound = input.split_whitespace().count() + input.lines().count() + 1;
            prop_assert!(parsed.unsupported_lines as usize <= token_bound);
            prop_assert!(parsed.domain_rules.len() <= token_bound);
            prop_assert!(parsed.network_rules.len() <= input.lines().count() + 1);
            for rule in &parsed.domain_rules {
                prop_assert!(valid_list_domain(&rule.name));
                prop_assert!(normalize_domain(&rule.name).as_deref() == Some(rule.name.as_str()));
                prop_assert!(rule.line > 0);
                prop_assert_eq!(rule.list_id, 77);
            }
            for rule in &parsed.network_rules {
                prop_assert!(rule.line > 0);
                prop_assert_eq!(rule.list_id, 77);
            }
            Ok(())
        })
        .unwrap();
}

#[cfg(target_os = "linux")]
fn resident_memory_kb() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmRSS:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "release-build performance acceptance check"]
fn compiled_index_release_performance_300k_domains() {
    let mut input = String::new();
    for i in 0..300_000u32 {
        input.push_str(&format!("d{i}.example{i}.com\n"));
    }
    let parse_start = std::time::Instant::now();
    let parsed = parse_filter_list(&input, 1, FilterRuleOrigin::Subscription);
    let memory_before_kb = resident_memory_kb();
    let compile_start = std::time::Instant::now();
    let index = CompiledDomainIndex::compile(&parsed.domain_rules);
    let compile_elapsed = compile_start.elapsed();
    let memory_after_kb = resident_memory_kb();
    eprintln!(
        "parsed {} rules in {:?}; compiled in {:?}; active {}, redundant {}; index rss delta {:?}",
        parsed.domain_rules.len(),
        parse_start.elapsed(),
        compile_elapsed,
        index.domain_rule_count,
        index.redundant_rule_count,
        memory_before_kb
            .zip(memory_after_kb)
            .map(|(before, after)| after.saturating_sub(before))
    );

    let mut hit_times = Vec::new();
    let mut miss_times = Vec::new();
    for i in 0..20_000u32 {
        let hit = format!("www.d{}.example{}.com", i % 300_000, i % 300_000);
        let miss = format!("www.unknown{}.example", i);
        let started = std::time::Instant::now();
        assert!(index.decide(&hit).unwrap().is_blocked());
        hit_times.push(started.elapsed());
        let started = std::time::Instant::now();
        assert!(!index.decide(&miss).unwrap().is_blocked());
        miss_times.push(started.elapsed());
    }
    let fst_bytes = [
        &index.safety_allow,
        &index.personal_allow,
        &index.personal_block,
        &index.subscription_exceptions,
        &index.subscription_blocks,
    ]
    .iter()
    .map(|space| space.exact.as_fst().as_bytes().len() + space.suffixes.as_fst().as_bytes().len())
    .sum::<usize>();
    eprintln!("retained index estimate: fst {} bytes", fst_bytes);

    hit_times.sort_unstable();
    miss_times.sort_unstable();
    let hit_p99 = hit_times[(hit_times.len() * 99) / 100];
    let miss_p99 = miss_times[(miss_times.len() * 99) / 100];
    eprintln!("lookup p99: hit {hit_p99:?}, miss {miss_p99:?}");
    eprintln!(
        "pf11-benchmark workload=adblock-lookup rules={} compile_ms={:.3} hit_p99_us={:.3} miss_p99_us={:.3} fst_bytes={}",
        parsed.domain_rules.len(),
        compile_elapsed.as_secs_f64() * 1000.0,
        hit_p99.as_secs_f64() * 1_000_000.0,
        miss_p99.as_secs_f64() * 1_000_000.0,
        fst_bytes
    );
    assert!(compile_elapsed < std::time::Duration::from_secs(3));
    assert!(hit_p99 < std::time::Duration::from_micros(50));
    assert!(miss_p99 < std::time::Duration::from_micros(50));
}
