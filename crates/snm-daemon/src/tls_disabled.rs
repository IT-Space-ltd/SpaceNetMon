use crate::state::{Actor, append_audit, read_setting, write_setting};
use crate::tls_redirect;
use snm_core::{TlsInspectionConfig, TlsInspectionStatus};
use snm_dns::resolver::FilterRuntime;

const CONFIG_KEY: &str = "tls_inspection_config_v1";
const UNAVAILABLE: &str = "TLS inspection is not compiled into this daemon build (feature `tls-inspection` is disabled); stored settings are preserved but never enforced";

/// Honest no-op manager used by daemon binaries built without the
/// `tls-inspection` feature. It intentionally contains no CA, proxy, MITM,
/// or QUIC-classifier implementation. Redirection cleanup remains available
/// through `tls_redirect` so recovery can remove artifacts created by an
/// earlier feature-enabled daemon binary.
pub struct TlsInspectionManager {
    config: TlsInspectionConfig,
    last_error: String,
}

impl TlsInspectionManager {
    pub fn load(_filter_runtime: FilterRuntime) -> Self {
        let config = read_setting(CONFIG_KEY)
            .ok()
            .flatten()
            .and_then(|value| serde_json::from_str::<TlsInspectionConfig>(&value).ok())
            .filter(|config| config.validate().is_ok())
            .unwrap_or_default();
        let mut last_error = UNAVAILABLE.to_string();
        if tls_redirect::redirect_script_present() {
            match tls_redirect::clear_redirect() {
                Ok(()) => last_error.push_str(
                    "; stale TLS redirection/QUIC controls left by a feature-enabled build were removed",
                ),
                Err(e) => last_error
                    .push_str(&format!("; stale TLS redirection/QUIC cleanup failed: {e}")),
            }
        }
        Self { config, last_error }
    }

    pub fn config(&self) -> TlsInspectionConfig {
        self.config.clone()
    }

    pub fn status(&self) -> TlsInspectionStatus {
        TlsInspectionStatus {
            config: self.config.clone(),
            implementation_available: false,
            enabled: false,
            proxy_running: false,
            proxy_endpoint: String::new(),
            transparent_active: false,
            forwarded_active: false,
            lan_proxy_endpoints: Vec::new(),
            lan_proxy_status: String::new(),
            lan_proxy_rejected_total: 0,
            lan_proxy_udp443_fallback_active: false,
            ca_present: false,
            ca_subject: String::new(),
            ca_created_unix_ms: 0,
            ca_expires_unix_ms: 0,
            ca_days_remaining: 0,
            active_inspected_connections: 0,
            inspected_total: 0,
            passed_through_total: 0,
            blocked_total: 0,
            never_intercept_total: 0,
            http_requests_total: 0,
            http_blocked_total: 0,
            quic_packets_queued: 0,
            quic_flows_allowed: 0,
            quic_flows_blocked: 0,
            quic_packets_dropped: 0,
            recent_http: Vec::new(),
            recent_flows: Vec::new(),
            last_error: self.last_error.clone(),
        }
    }

    /// Accept only configuration that keeps inspection disabled. Enabling or
    /// changing active inspection parameters is an explicit error in a
    /// feature-off build rather than a stored silent no-op. Persisting the
    /// disabled state remains useful for recovery and for preserving the rest
    /// of the expert configuration until a feature-enabled daemon loads it.
    pub fn set_config(&mut self, config: TlsInspectionConfig, actor: Actor) -> Result<(), String> {
        if config.enabled {
            return Err(UNAVAILABLE.into());
        }
        config.validate().map_err(|e| e.to_string())?;
        let json = serde_json::to_string(&config).map_err(|e| e.to_string())?;
        write_setting(CONFIG_KEY, &json)
            .map_err(|e| format!("cannot store TLS inspection configuration: {e}"))?;
        self.config = config;
        if let Err(e) = tls_redirect::clear_redirect() {
            self.last_error = format!("{UNAVAILABLE}; TLS redirection/QUIC cleanup failed: {e}");
        }
        append_audit(
            actor,
            "tls_inspection_config",
            "disabled in a daemon build without TLS inspection support",
        )
        .map_err(|e| format!("cannot write TLS inspection audit entry: {e}"))?;
        Ok(())
    }

    pub fn export_ca_pem(&self) -> Result<String, String> {
        Err(UNAVAILABLE.into())
    }

    pub fn rotate_ca(&mut self, _actor: Actor) -> Result<(), String> {
        Err(UNAVAILABLE.into())
    }

    pub fn shutdown(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feature_off_manager_reports_unavailable_and_rejects_enablement() {
        // Construct the no-op manager directly: loading the real daemon state
        // is intentionally reserved for production because it can perform
        // recovery cleanup of stale redirection artifacts.
        let mut manager = TlsInspectionManager {
            config: TlsInspectionConfig::default(),
            last_error: UNAVAILABLE.into(),
        };
        let status = manager.status();
        assert!(!status.implementation_available);
        assert!(!status.enabled);
        assert!(!status.proxy_running);
        assert!(status.last_error.contains("not compiled"));
        let config = TlsInspectionConfig {
            enabled: true,
            ..TlsInspectionConfig::default()
        };
        let error = manager
            .set_config(config, crate::state::local_cli_actor())
            .expect_err("feature-off builds must reject TLS enablement");
        assert!(error.contains("not compiled"));
    }
}
