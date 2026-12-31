pub mod encrypted;
pub mod resolver;
pub mod system;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum DnsMode {
    #[default]
    Disabled,
    LocalFilteringResolver,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsFilterConfig {
    pub mode: DnsMode,
    pub listen_addr: String,
    pub upstreams: Vec<String>,
}

impl Default for DnsFilterConfig {
    fn default() -> Self {
        Self {
            mode: DnsMode::Disabled,
            listen_addr: "127.0.0.1:5353".into(),
            upstreams: Vec::new(),
        }
    }
}

/// Restore DNS configuration owned by Space Net Monitor. This is deliberately
/// idempotent so recovery can run even after a partial failure or daemon crash.
pub fn remove_owned_dns_configuration() -> Result<Vec<String>, String> {
    system::remove_owned_dns_configuration_detailed()
}

#[cfg(test)]
mod tests {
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
}
