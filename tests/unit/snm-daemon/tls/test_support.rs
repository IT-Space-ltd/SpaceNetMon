use super::*;

pub(crate) fn test_leaf_issuer() -> (TlsLeafIssuer, String, String, String) {
    let ca = generate_ca(&[]).expect("generate test TLS CA");
    let mut config = TlsInspectionConfig {
        enabled: true,
        ..Default::default()
    };
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "example".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Domain,
        action: snm_core::TlsInspectionAction::Inspect,
        value: "example.com".into(),
        ports: vec![snm_core::PortRange::single(443)],
        note: String::new(),
        ..Default::default()
    });
    let stats = Arc::new(TlsProxyStats::default());
    let (leaf_cert, leaf_key) =
        issue_leaf_material(&ca.key_pem, &config, &stats, "www.example.com", 443, None)
            .expect("issue test leaf");
    (
        TlsLeafIssuer {
            ca_key_pem: ca.key_pem,
            config,
            stats,
            cache: Arc::new(Mutex::new(LruCache::new(256))),
        },
        ca.cert_pem,
        leaf_cert.pem(),
        leaf_key.serialize_pem(),
    )
}

pub(super) fn issuer_from_stored(
    ca: &StoredTlsCa,
) -> Result<Issuer<'static, KeyPair>, rcgen::Error> {
    let key = KeyPair::from_pem(&ca.key_pem)?;
    Ok(Issuer::new(ca_params(&[]), key))
}

/// Fresh test CA plus a signer for upstream-validation tests in sibling
/// modules. This helper is test-only; production leaf issuance keeps its own
/// stricter scope checks.
pub(crate) fn test_ca_issuer() -> (Issuer<'static, KeyPair>, String) {
    let ca = generate_ca(&[]).expect("generate upstream-validation test CA");
    let issuer = issuer_from_stored(&ca).expect("load upstream-validation test CA");
    (issuer, ca.cert_pem)
}
