use std::io::Read;
use std::time::Duration;

#[allow(deprecated)]
pub fn install_rustls_ring_provider() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub fn agent(timeout: Duration) -> ureq::Agent {
    install_rustls_ring_provider();
    ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .build(),
    )
}

pub fn read_body_to_string(
    response: ureq::http::Response<ureq::Body>,
) -> Result<String, ureq::Error> {
    let mut body = String::new();
    response
        .into_body()
        .into_reader()
        .read_to_string(&mut body)?;
    Ok(body)
}

#[cfg(test)]
#[path = "../../../tests/unit/snm-app/http.rs"]
mod tests;
