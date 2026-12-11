#[cfg(target_os = "linux")]
use crate::state::state_dir;
#[cfg(target_os = "linux")]
use snm_core::PortRange;
use snm_core::TlsInspectionConfig;
#[cfg(target_os = "linux")]
use snm_core::TlsQuicMode;
#[cfg(target_os = "linux")]
use std::fmt::Write as _;
#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_os = "linux")]
pub const TLS_REDIRECT_TABLE: &str = "spacenetmon_tls";
#[cfg(target_os = "linux")]
pub const TLS_UPSTREAM_MARK: u32 = 0x534e_544c;
#[cfg(target_os = "linux")]
static REDIRECT_ACTIVE: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "linux")]
pub fn redirect_active() -> bool {
    REDIRECT_ACTIVE.load(Ordering::SeqCst)
}

#[cfg(target_os = "linux")]
fn port_ranges_for_redirect(config: &TlsInspectionConfig) -> Result<Vec<PortRange>, String> {
    let mut ranges = Vec::<PortRange>::new();
    for entry in &config.scope {
        if !entry.enabled {
            continue;
        }
        if entry.ports.is_empty() {
            return Err(format!(
                "TLS scope {:?} applies to all ports; transparent redirection requires explicit TCP port ranges",
                entry.id
            ));
        }
        for range in &entry.ports {
            if range.start == 0 || range.start > range.end {
                return Err(format!(
                    "TLS scope {:?} has an invalid transparent redirection port range",
                    entry.id
                ));
            }
            if !ranges.contains(range) {
                ranges.push(*range);
            }
        }
    }
    ranges.sort_by_key(|range| (range.start, range.end));
    ranges.dedup();
    if ranges.is_empty() {
        return Err("transparent TLS redirection needs at least one enabled scope".into());
    }
    if ranges.len() > 64 {
        return Err("transparent TLS redirection supports at most 64 distinct port ranges".into());
    }
    Ok(ranges)
}

#[cfg(target_os = "linux")]
pub fn render_linux_redirect_script(
    table: &str,
    proxy_port: u16,
    ranges: &[PortRange],
    redirect_tcp: bool,
    block_quic: bool,
) -> Result<String, String> {
    if table.is_empty()
        || table.len() > 64
        || !table
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err("unsafe nftables table name for TLS redirection".into());
    }
    if !redirect_tcp && !block_quic {
        return Err("TLS redirection table would contain no rules".into());
    }
    if redirect_tcp && (proxy_port == 0 || ranges.is_empty() || ranges.len() > 64) {
        return Err("invalid TLS redirection proxy port or port ranges".into());
    }
    let ports = ranges
        .iter()
        .map(|range| {
            if range.start == range.end {
                range.start.to_string()
            } else {
                format!("{}-{}", range.start, range.end)
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let mut out = String::new();
    let _ = writeln!(out, "destroy table inet {table}");
    let _ = writeln!(out, "table inet {table} {{");
    if redirect_tcp {
        let _ = writeln!(out, "  chain output {{");
        let _ = writeln!(
            out,
            "    type nat hook output priority -100; policy accept;"
        );
        // Marked upstream sockets opened by the privileged daemon must not be
        // redirected back into the proxy. Client connections do not carry this
        // mark, regardless of whether they run as root.
        let _ = writeln!(
            out,
            "    meta nfproto ipv4 meta mark 0x{TLS_UPSTREAM_MARK:08x} accept"
        );
        let _ = writeln!(
            out,
            "    meta nfproto ipv6 meta mark 0x{TLS_UPSTREAM_MARK:08x} accept"
        );
        let _ = writeln!(
            out,
            "    meta nfproto ipv4 tcp dport {{ {ports} }} redirect to :{proxy_port}"
        );
        let _ = writeln!(
            out,
            "    meta nfproto ipv6 tcp dport {{ {ports} }} redirect to :{proxy_port}"
        );
        let _ = writeln!(out, "  }}");
    }
    if block_quic {
        let _ = writeln!(out, "  chain quic_output {{");
        let _ = writeln!(
            out,
            "    type filter hook output priority 0; policy accept;"
        );
        // QUIC/HTTP3 cannot be intercepted by the initial TCP proxy. Blocking
        // UDP/443 lets clients fall back to TCP TLS; custom QUIC ports remain
        // outside this conservative first boundary.
        let _ = writeln!(out, "    meta nfproto ipv4 udp dport 443 reject");
        let _ = writeln!(out, "    meta nfproto ipv6 udp dport 443 reject");
        let _ = writeln!(out, "  }}");
    }
    let _ = writeln!(out, "}}");
    Ok(out)
}

#[cfg(target_os = "linux")]
fn run_nft(args: &[&str]) -> Result<String, String> {
    let output = Command::new("nft")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run nft: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        Err(format!(
            "nft {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(target_os = "linux")]
fn redirect_script_path() -> std::path::PathBuf {
    state_dir().join("tls-redirect.nft")
}

#[cfg(target_os = "linux")]
pub fn redirect_script_present() -> bool {
    redirect_script_path().exists()
}

#[cfg(not(target_os = "linux"))]
pub fn redirect_script_present() -> bool {
    false
}

#[cfg(target_os = "linux")]
pub fn install_redirect(config: &TlsInspectionConfig, proxy_port: u16) -> Result<(), String> {
    let redirect_tcp = config.transparent_enabled;
    let block_quic = config.quic_mode == TlsQuicMode::Block;
    let ranges = if redirect_tcp {
        port_ranges_for_redirect(config)?
    } else {
        Vec::new()
    };
    let script = render_linux_redirect_script(
        TLS_REDIRECT_TABLE,
        proxy_port,
        &ranges,
        redirect_tcp,
        block_quic,
    )?;
    let path = redirect_script_path();
    std::fs::write(&path, script)
        .map_err(|e| format!("cannot write TLS redirection nftables script: {e}"))?;
    let path = path.to_string_lossy().to_string();
    run_nft(&["-c", "-f", &path]).map_err(|e| format!("invalid TLS redirection rules: {e}"))?;
    run_nft(&["-f", &path])
        .map(|_| ())
        .map_err(|e| format!("cannot install TLS redirection rules: {e}"))?;
    REDIRECT_ACTIVE.store(redirect_tcp, Ordering::SeqCst);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn install_redirect(_config: &TlsInspectionConfig, _proxy_port: u16) -> Result<(), String> {
    Err("transparent TLS redirection is currently implemented only on Linux nftables".into())
}

#[cfg(target_os = "linux")]
pub fn clear_redirect() -> Result<(), String> {
    let result = match run_nft(&["delete", "table", "inet", TLS_REDIRECT_TABLE]) {
        Ok(_) => Ok(()),
        Err(e) if e.contains("No such file") || e.contains("does not exist") => Ok(()),
        Err(e) => Err(e),
    };
    if result.is_ok() {
        REDIRECT_ACTIVE.store(false, Ordering::SeqCst);
        let _ = std::fs::remove_file(redirect_script_path());
    }
    result
}

#[cfg(not(target_os = "linux"))]
pub fn clear_redirect() -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_script_is_dual_stack_and_excludes_marked_upstream() {
        let script = render_linux_redirect_script(
            TLS_REDIRECT_TABLE,
            18080,
            &[
                PortRange::single(443),
                PortRange {
                    start: 8443,
                    end: 8444,
                },
            ],
            true,
            false,
        )
        .unwrap();
        assert!(script.contains("table inet spacenetmon_tls"));
        assert!(script.contains("meta nfproto ipv4 meta mark 0x534e544c accept"));
        assert!(script.contains("meta nfproto ipv6 meta mark 0x534e544c accept"));
        assert!(!script.contains("skuid"));
        assert!(
            script.contains("meta nfproto ipv4 tcp dport { 443, 8443-8444 } redirect to :18080")
        );
        assert!(
            script.contains("meta nfproto ipv6 tcp dport { 443, 8443-8444 } redirect to :18080")
        );
    }

    #[test]
    fn quic_block_can_render_without_tcp_redirect() {
        let script = render_linux_redirect_script(TLS_REDIRECT_TABLE, 0, &[], false, true).unwrap();
        assert!(script.contains("chain quic_output"));
        assert!(script.contains("meta nfproto ipv4 udp dport 443 reject"));
        assert!(script.contains("meta nfproto ipv6 udp dport 443 reject"));
        assert!(!script.contains("redirect to"));
    }

    #[test]
    fn transparent_redirect_rejects_unbounded_ports() {
        let mut config = TlsInspectionConfig::default();
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "all".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            value: "example.com".into(),
            ..Default::default()
        });
        assert!(port_ranges_for_redirect(&config).is_err());
    }
    #[test]
    fn transparent_redirect_includes_explicitly_ported_application_scopes() {
        let mut config = TlsInspectionConfig::default();
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "app".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Application,
            value: "/usr/bin/example".into(),
            ports: vec![PortRange::single(443)],
            ..Default::default()
        });
        assert_eq!(
            port_ranges_for_redirect(&config).unwrap(),
            vec![PortRange::single(443)]
        );
    }
}
