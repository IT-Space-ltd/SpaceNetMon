use super::*;

#[test]
fn noop_firewall_can_be_repeatedly_cleared() {
    let mut fw = NoopFirewall::default();
    fw.apply_rules(&[]).unwrap();
    assert!(fw.installed);
    fw.clear_all().unwrap();
    fw.clear_all().unwrap();
    assert!(!fw.installed);
}

#[test]
fn noop_backend_reports_the_explicit_none_backend_name() {
    let fw = NoopFirewall::default();
    assert_eq!(FirewallBackend::backend_name(&fw), "none");
}
