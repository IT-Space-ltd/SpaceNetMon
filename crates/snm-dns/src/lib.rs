pub mod resolver;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum DnsMode {
    Disabled,
    LocalFilteringResolver,
}

impl Default for DnsMode {
    fn default() -> Self {
        Self::Disabled
    }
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

/// Phase 1 does not alter system DNS. Later resolver cleanup belongs here and
/// must remain idempotent so recovery can run even after a partial failure.
pub fn remove_owned_dns_configuration() -> Result<Vec<String>, String> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_is_idempotent() {
        remove_owned_dns_configuration().unwrap();
        remove_owned_dns_configuration().unwrap();
    }
}
