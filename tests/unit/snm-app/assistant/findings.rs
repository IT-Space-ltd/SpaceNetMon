use super::*;

fn finding(kind: &str, subject: Subject) -> Finding {
    Finding::new(
        FindingKind::new(kind).expect("valid finding kind"),
        Severity::Medium,
        subject,
        FactMap::new(),
        UnixMillis(1000),
        PlaybookReference::new(kind).expect("valid playbook reference"),
    )
}

#[test]
fn stable_key_depends_only_on_kind_and_subject() {
    let subject = Subject::rule("rule 42/udp").expect("valid subject");
    let mut first = finding("PB-R01", subject.clone());
    let second = finding("PB-R01", subject);
    first.severity = Severity::High;
    assert_eq!(first.stable_key(), second.stable_key());
    assert_eq!(first.id.as_str(), first.stable_key().as_str());
    assert_eq!(first.stable_key().as_str(), "PB-R01|rule|rule%2042%2Fudp");
}

#[test]
fn stable_keys_do_not_collide_across_subject_kinds_or_separators() {
    let rule = finding(
        "PB-R01",
        Subject::new(SubjectKind::Rule, "app|x").expect("valid subject"),
    );
    let app = finding(
        "PB-R01",
        Subject::new(SubjectKind::App, "x").expect("valid subject"),
    );
    assert_ne!(rule.stable_key(), app.stable_key());

    let plain = finding("PB-R01", Subject::rule("host name").expect("valid subject"));
    let separator = finding(
        "PB-R01",
        Subject::rule("host%20name").expect("valid subject"),
    );
    assert_ne!(plain.stable_key(), separator.stable_key());
}

#[test]
fn long_subject_ids_use_a_deterministic_hashed_component() {
    let long = "x".repeat(300);
    let subject = Subject::device(long).expect("valid subject");
    let fragment = subject.canonical_fragment();
    assert!(fragment.starts_with("device|sha256-"));
    assert!(fragment.len() < 90);
}

#[test]
fn canonical_stable_keys_validate_shape_and_printable_ascii() {
    assert_eq!(
        Subject::domain("example.test")
            .expect("valid domain subject")
            .kind,
        SubjectKind::Domain
    );
    assert_eq!(
        Subject::list("list-1").expect("valid list subject").kind,
        SubjectKind::List
    );
    assert_eq!(
        Subject::service("service-1")
            .expect("valid service subject")
            .kind,
        SubjectKind::Service
    );
    assert_eq!(
        Subject::system("system")
            .expect("valid system subject")
            .kind,
        SubjectKind::System
    );
    let subject = Subject::app("example-app").expect("valid subject");
    let kind = FindingKind::new("PB-T05").expect("valid finding kind");
    assert_eq!(kind.to_string(), "PB-T05");
    let key = StableKey::derive(&kind, &subject);
    assert!(StableKey::from_canonical(key.as_str()).is_ok());
    assert!(StableKey::from_canonical("missing-separators").is_err());
    assert!(StableKey::from_canonical("PB-T05|app|white space").is_err());
}
