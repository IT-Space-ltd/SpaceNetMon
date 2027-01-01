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
