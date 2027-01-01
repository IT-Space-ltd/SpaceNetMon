use snm_core::filter::{
    CompiledDomainIndex, DomainDecision, DomainFilterRule, DomainPatternKind, FilterRuleAction,
    FilterRuleOrigin,
};
use std::path::PathBuf;

struct TemporaryIndexDir(PathBuf);

impl TemporaryIndexDir {
    fn new(name: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time is after the Unix epoch")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("snm-core-{name}-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&path).expect("create unique temporary index directory");
        Self(path)
    }
}

impl Drop for TemporaryIndexDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn subscription_rule(name: &str, line: u32) -> DomainFilterRule {
    DomainFilterRule {
        name: name.into(),
        kind: DomainPatternKind::ExactHost,
        action: FilterRuleAction::Block,
        origin: FilterRuleOrigin::Subscription,
        list_id: 3,
        line,
    }
}

#[test]
fn duplicate_exact_rules_keep_the_deterministic_first_source_metadata() {
    assert!(matches!(
        CompiledDomainIndex::default().decide_normalized("empty.example"),
        DomainDecision::Forward
    ));
    let index = CompiledDomainIndex::compile(&[
        subscription_rule("duplicate.example", 11),
        subscription_rule("duplicate.example", 7),
    ]);

    assert_eq!(index.domain_rule_count, 1);
    match index.decide_normalized("duplicate.example") {
        DomainDecision::Block(hit) => {
            assert_eq!(hit.pattern, "duplicate.example");
            assert_eq!(hit.list_id, 3);
            assert_eq!(hit.line, 7);
        }
        other => panic!("duplicate exact rule must block deterministically, got {other:?}"),
    }
}

#[test]
fn compile_mapped_publishes_a_reopenable_index_with_matching_fingerprint() {
    let temp = TemporaryIndexDir::new("mapped-index");
    let rules = vec![subscription_rule("mapped.example", 42)];

    let (memory_index, path) = CompiledDomainIndex::compile_mapped(&rules, &temp.0)
        .expect("compile and publish mapped index");
    assert!(path.is_file());
    assert!(
        memory_index
            .decide_normalized("mapped.example")
            .is_blocked()
    );
    assert_eq!(
        CompiledDomainIndex::mapped_index_fingerprint(&path).expect("read zero fingerprint"),
        0
    );
    assert!(
        CompiledDomainIndex::open_mapped_with_fingerprint(&path, 1)
            .expect("fingerprint mismatch is a cache miss")
            .is_none()
    );

    let reopened = CompiledDomainIndex::open_mapped(&path).expect("reopen published index");
    match reopened.decide_normalized("deep.mapped.example") {
        DomainDecision::Forward => {}
        other => panic!("exact host rule must not match a subdomain, got {other:?}"),
    }
    match reopened.decide_normalized("mapped.example") {
        DomainDecision::Block(hit) => {
            assert_eq!(hit.pattern, "mapped.example");
            assert_eq!(hit.line, 42);
        }
        other => panic!("mapped exact rule must survive reopening, got {other:?}"),
    }
}

#[test]
fn corrupt_or_truncated_mapped_index_headers_are_rejected() {
    let temp = TemporaryIndexDir::new("corrupt-index");
    let truncated = temp.0.join("truncated.snmfst");
    std::fs::write(&truncated, b"snm").expect("write truncated fixture");
    let error = CompiledDomainIndex::mapped_index_fingerprint(&truncated)
        .expect_err("a short file cannot contain a complete header");
    assert!(
        error
            .to_string()
            .contains("cannot read compiled domain index header")
    );

    let wrong_magic = temp.0.join("wrong-magic.snmfst");
    std::fs::write(&wrong_magic, vec![0u8; 224]).expect("write wrong-magic fixture");
    let error = CompiledDomainIndex::open_mapped(&wrong_magic)
        .err()
        .expect("a header with unknown magic must be rejected");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("unknown format"));

    let corrupt_segments = temp.0.join("corrupt-segments.snmfst");
    let mut header = vec![0u8; 224];
    header[..8].copy_from_slice(b"SNMFST01");
    std::fs::write(&corrupt_segments, header).expect("write corrupt segment fixture");
    let error = CompiledDomainIndex::open_mapped(&corrupt_segments)
        .err()
        .expect("zero-length mapped segments must be rejected");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("segment table is corrupt"));

    let corrupt_fst = temp.0.join("corrupt-fst.snmfst");
    let mut header = vec![0u8; 224];
    header[..8].copy_from_slice(b"SNMFST01");
    for slot in 0..12 {
        let offset = 224 + slot as u64;
        header[32 + slot * 16..40 + slot * 16].copy_from_slice(&offset.to_le_bytes());
        header[40 + slot * 16..48 + slot * 16].copy_from_slice(&1u64.to_le_bytes());
    }
    header.extend_from_slice(&[0u8; 12]);
    std::fs::write(&corrupt_fst, header).expect("write corrupt FST fixture");
    let error = CompiledDomainIndex::open_mapped(&corrupt_fst)
        .err()
        .expect("invalid FST bytes must fail validation");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("FST validation failed"));
}
