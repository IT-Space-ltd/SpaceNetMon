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
#[path = "../../../tests/unit/snm-dns/lib.rs"]
mod tests;
