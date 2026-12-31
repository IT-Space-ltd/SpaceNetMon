pub mod linux;
pub mod macos;
pub mod tls_process;
#[cfg(target_os = "windows")]
pub mod windows;
/// Filter planning for the WFP backend. Not Windows-gated so the threat
/// enforcement semantics are unit-tested on development hosts.
pub mod windows_plan;

use snm_core::FirewallRule;

pub const LINUX_NFT_TABLE: &str = "spacenetmon";
pub const WINDOWS_WFP_PROVIDER: &str = "SpaceNetMon";
pub const MACOS_PF_ANCHOR: &str = "spacenetmon";

#[derive(Clone, Debug, Default)]
pub struct FirewallStatus {
    pub active: bool,
    pub backend: String,
    pub detail: String,
}

pub trait FirewallBackend {
    fn backend_name(&self) -> &'static str;
    fn apply_rules(&mut self, rules: &[FirewallRule]) -> Result<(), String>;
    fn clear_all(&mut self) -> Result<(), String>;
}

#[derive(Clone, Debug, Default)]
pub struct NoopFirewall {
    pub installed: bool,
}

impl FirewallBackend for NoopFirewall {
    fn backend_name(&self) -> &'static str {
        "none"
    }

    fn apply_rules(&mut self, _rules: &[FirewallRule]) -> Result<(), String> {
        self.installed = true;
        Ok(())
    }

    fn clear_all(&mut self) -> Result<(), String> {
        self.installed = false;
        Ok(())
    }
}

/// Phase 1 installs no kernel firewall objects. This function is deliberately
/// idempotent and is the single place later nft/WFP/pf cleanup must be added.
pub fn remove_owned_kernel_objects() -> Result<Vec<String>, String> {
    #[cfg(target_os = "linux")]
    {
        linux::LinuxNftablesFirewall::default().clear_all()?;
    }
    #[cfg(target_os = "macos")]
    {
        macos::MacosPfFirewall::default().clear_anchor()?;
    }
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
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
}
