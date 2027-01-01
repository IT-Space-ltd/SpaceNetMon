use super::*;

#[test]
fn recovery_is_idempotent() {
    let dir = std::env::temp_dir().join(format!("snm-dns-lib-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    system::restore_owned_dns_configuration_in_state_dir(&dir).unwrap();
    system::restore_owned_dns_configuration_in_state_dir(&dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn filter_config_default_is_disabled_with_no_upstreams() {
    let config = DnsFilterConfig::default();
    assert_eq!(config.mode, DnsMode::Disabled);
    assert_eq!(config.listen_addr, "127.0.0.1:5353");
    assert!(config.upstreams.is_empty());
}
