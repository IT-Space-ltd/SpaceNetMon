use interprocess::local_socket::{ConnectOptions, Stream};
use redb::{ReadableDatabase, ReadableTable};
#[cfg(target_os = "linux")]
use sha2::Digest;
use snm_ipc::{IpcCommand, IpcResult, WireRequest, WireResponse, read_frame, write_frame};
use std::process::{Child, Command};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TestDaemon {
    child: Child,
    namespace: String,
    state_dir: std::path::PathBuf,
    ipc_dir: std::path::PathBuf,
}

impl TestDaemon {
    fn start() -> Self {
        let unique = format!(
            "snm-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let state_dir = std::env::temp_dir().join(&unique);
        let ipc_dir = std::env::temp_dir().join(format!("{unique}-ipc"));
        let child = Command::new(env!("CARGO_BIN_EXE_spacenetmond"))
            .arg("run")
            .env("SNM_IPC_NAMESPACE", &unique)
            .env("SNM_IPC_DIR", &ipc_dir)
            .env("SNM_DAEMON_STATE_DIR", &state_dir)
            .stderr(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn test daemon");
        let mut this = Self {
            child,
            namespace: unique,
            state_dir,
            ipc_dir,
        };
        this.wait_for_ipc();
        this
    }

    fn wait_for_ipc(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Ok(IpcResult::HelloOk { .. }) = snm_ipc::request_with_namespace(
                &self.namespace,
                IpcCommand::Hello {
                    client: "integration-test".into(),
                },
            ) {
                return;
            }
            if let Ok(Some(_)) = self.child.try_wait() {
                panic!("test daemon exited before IPC became ready");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("test daemon IPC did not become ready");
    }
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = snm_ipc::request_with_namespace(&self.namespace, IpcCommand::Shutdown);
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if matches!(self.child.try_wait(), Ok(Some(_))) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.state_dir);
        let _ = std::fs::remove_dir_all(&self.ipc_dir);
    }
}

#[cfg(target_os = "linux")]
struct ChildProcess(Child);

#[cfg(target_os = "linux")]
impl ChildProcess {
    fn spawn(command: &str, args: &[&str]) -> Self {
        Self(
            Command::new(command)
                .args(args)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap_or_else(|e| panic!("spawn {command}: {e}")),
        )
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }
}

#[cfg(target_os = "linux")]
impl Drop for ChildProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
#[test]
fn daemon_exits_gracefully_on_sigterm() {
    let mut daemon = TestDaemon::start();
    unsafe {
        assert_eq!(
            libc::kill(daemon.child.id() as libc::pid_t, libc::SIGTERM),
            0
        );
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(Some(status)) = daemon.child.try_wait() {
            assert!(status.success(), "daemon exited unsuccessfully: {status}");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not exit after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn daemon_exits_gracefully_on_ipc_shutdown() {
    let mut daemon = TestDaemon::start();
    let response = snm_ipc::request_with_namespace(&daemon.namespace, IpcCommand::Shutdown)
        .expect("shutdown request");
    assert!(
        matches!(response, IpcResult::Ack),
        "unexpected shutdown response: {response:?}"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(Some(status)) = daemon.child.try_wait() {
            assert!(status.success(), "daemon exited unsuccessfully: {status}");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not exit after IPC shutdown"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn daemon_serves_versioned_typed_ipc_and_rejects_wrong_version() {
    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();

    let status =
        snm_ipc::request_with_namespace(namespace, IpcCommand::Status).expect("status request");
    let IpcResult::Status(status) = status else {
        panic!("unexpected status response: {status:?}");
    };
    assert_eq!(status.protocol_version, snm_core::IPC_PROTOCOL_VERSION);

    let ack = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetProtectionEnabled { enabled: true },
    )
    .expect("set request");
    assert!(matches!(ack, IpcResult::Ack));

    let report = snm_ipc::request_with_namespace(namespace, IpcCommand::DisableAll)
        .expect("disable request");
    let IpcResult::DisableReport(report) = report else {
        panic!("unexpected disable response: {report:?}");
    };
    if !report.kernel_objects_removed {
        assert!(
            !report.warnings.is_empty(),
            "failed cleanup must surface an explicit warning"
        );
    }
    let policy_db = daemon.state_dir.join("policy.redb");
    assert!(policy_db.exists());
    let db = redb::Database::open(policy_db).expect("open policy database");
    const AUDIT: redb::TableDefinition<u64, &str> = redb::TableDefinition::new("audit");
    const SETTINGS: redb::TableDefinition<&str, &str> = redb::TableDefinition::new("settings");
    let read = db.begin_read().expect("read policy database");
    let audit_table = read.open_table(AUDIT).expect("open audit table");
    let entries: Vec<String> = audit_table
        .iter()
        .expect("scan audit table")
        .flatten()
        .map(|(_, value)| value.value().to_string())
        .collect();
    assert!(entries.iter().any(|entry| entry.contains("set_protection")));
    assert!(entries.iter().any(|entry| entry.contains("disable_all")));
    assert!(
        entries
            .iter()
            .any(|entry| entry.contains("unix-uid:") || entry.contains("windows-pid:"))
    );
    let settings = read.open_table(SETTINGS).expect("open settings table");
    assert_eq!(
        settings.get("protection_enabled").unwrap().unwrap().value(),
        "false"
    );

    let stream = ConnectOptions::new()
        .name(snm_ipc::endpoint_name_for(namespace).unwrap())
        .connect_sync_as::<Stream>()
        .expect("manual IPC connect");
    write_frame(
        &stream,
        &WireRequest {
            version: 99,
            command: IpcCommand::Status,
        },
    )
    .unwrap();
    let response: WireResponse = read_frame(&stream).unwrap();
    let IpcResult::Error { code, .. } = response.result else {
        panic!("wrong-version request was not rejected");
    };
    assert_eq!(code, "protocol_mismatch");
}

#[cfg(feature = "tls-inspection")]
#[test]
fn tls_inspection_ca_lifecycle_is_explicit_and_audited() {
    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();

    let mut config = snm_core::TlsInspectionConfig {
        enabled: true,
        proxy_port: 0,
        scope: vec![snm_core::TlsInspectionScopeEntry {
            id: "docs".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: vec![snm_core::PortRange {
                start: 443,
                end: 443,
            }],
            note: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetTlsInspectionConfig {
            config: config.clone(),
        },
    )
    .expect("set TLS config");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert!(status.enabled);
    assert!(status.ca_present);
    assert!(status.proxy_running);
    assert!(!status.proxy_endpoint.is_empty());
    assert!(daemon.state_dir.join("tls-inspection-ca.json").exists());

    let result = snm_ipc::request_with_namespace(namespace, IpcCommand::ExportTlsInspectionCa)
        .expect("export TLS CA");
    let IpcResult::TlsInspectionCa { pem } = result else {
        panic!("unexpected TLS CA response: {result:?}")
    };
    assert!(pem.contains("BEGIN CERTIFICATE"));
    assert!(!pem.contains("PRIVATE KEY"));

    config.enabled = false;
    let result =
        snm_ipc::request_with_namespace(namespace, IpcCommand::SetTlsInspectionConfig { config })
            .expect("disable TLS config");
    assert!(matches!(result, IpcResult::TlsInspectionStatus(_)));
    assert!(!daemon.state_dir.join("tls-inspection-ca.json").exists());

    let policy_db = daemon.state_dir.join("policy.redb");
    let db = redb::Database::open(policy_db).expect("open policy database");
    const AUDIT: redb::TableDefinition<u64, &str> = redb::TableDefinition::new("audit");
    let read = db.begin_read().expect("read policy database");
    let audit_table = read.open_table(AUDIT).expect("open audit table");
    let entries: Vec<String> = audit_table
        .iter()
        .expect("scan audit table")
        .flatten()
        .map(|(_, value)| value.value().to_string())
        .collect();
    assert!(
        entries
            .iter()
            .any(|entry| entry.contains("tls_inspection_ca_rotate"))
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry.contains("tls_inspection_ca_delete"))
    );
}

#[cfg(not(feature = "tls-inspection"))]
#[test]
fn tls_feature_off_status_is_explicit_and_enablement_is_rejected() {
    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();

    let status = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
        .expect("TLS status request");
    let IpcResult::TlsInspectionStatus(status) = status else {
        panic!("unexpected TLS status response: {status:?}");
    };
    assert!(!status.implementation_available);
    assert!(!status.enabled);
    assert!(!status.proxy_running);
    assert!(status.last_error.contains("not compiled"));

    let enabled = snm_core::TlsInspectionConfig {
        enabled: true,
        ..Default::default()
    };
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetTlsInspectionConfig { config: enabled },
    )
    .expect("TLS enablement response");
    let IpcResult::Error { code, message } = result else {
        panic!("feature-off TLS enablement must be an explicit error: {result:?}");
    };
    assert_eq!(code, "tls_inspection_failed");
    assert!(message.contains("not compiled"));

    let disabled = snm_core::TlsInspectionConfig::default();
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetTlsInspectionConfig { config: disabled },
    )
    .expect("disabled TLS config response");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("disabled TLS config must remain storable for recovery: {result:?}");
    };
    assert!(!status.implementation_available);

    let export = snm_ipc::request_with_namespace(namespace, IpcCommand::ExportTlsInspectionCa)
        .expect("TLS export response");
    assert!(matches!(export, IpcResult::Error { .. }));
    let rotate = snm_ipc::request_with_namespace(namespace, IpcCommand::RotateTlsInspectionCa)
        .expect("TLS rotate response");
    assert!(matches!(rotate, IpcResult::Error { .. }));
}

#[test]
fn disable_all_flag_is_available_without_a_running_daemon() {
    let unique = format!(
        "snm-offline-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let state_dir = std::env::temp_dir().join(&unique);
    let output = Command::new(env!("CARGO_BIN_EXE_spacenetmond"))
        .arg("--disable-all")
        .env("SNM_IPC_NAMESPACE", &unique)
        .env("SNM_DAEMON_STATE_DIR", &state_dir)
        .output()
        .expect("run offline recovery");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("kernel_objects_removed"));
    assert!(state_dir.join("policy.redb").exists());
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn daemon_compiles_lists_and_tests_domain_precedence_over_ipc() {
    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();

    let ack = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceAdblockList {
            list_id: 42,
            name: "Test list".into(),
            license: "MIT".into(),
            category: "Test".into(),
            url: None,
            content: "bad.example\n@@||allowed.bad.example^\nextra1.example\nextra2.example\nextra3.example\nextra4.example\n192.0.2.1\n".into(),
        },
    )
    .expect("replace adblock list");
    assert!(matches!(ack, IpcResult::Ack), "{ack:?}");

    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::TestDomain {
            domain: "www.bad.example".into(),
        },
    )
    .expect("test blocked domain");
    let IpcResult::DomainTest(result) = result else {
        panic!("unexpected domain test response: {result:?}")
    };
    assert_eq!(result.decision, "blocked");
    assert_eq!(result.matched_pattern.as_deref(), Some("bad.example"));

    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::TestDomain {
            domain: "allowed.bad.example".into(),
        },
    )
    .expect("test exception domain");
    let IpcResult::DomainTest(result) = result else {
        panic!("unexpected domain test response: {result:?}")
    };
    assert_eq!(result.decision, "allowed");

    let ack = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetPersonalAdblockList {
            allow: true,
            content: "bad.example\n".into(),
        },
    )
    .expect("set personal allowlist");
    assert!(matches!(ack, IpcResult::Ack), "{ack:?}");
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::TestDomain {
            domain: "www.bad.example".into(),
        },
    )
    .expect("test personal precedence");
    let IpcResult::DomainTest(result) = result else {
        panic!("unexpected domain test response: {result:?}")
    };
    assert_eq!(result.decision, "allowed");
    assert_eq!(result.origin.as_deref(), Some("Personal"));

    let status = snm_ipc::request_with_namespace(namespace, IpcCommand::AdblockStatus)
        .expect("adblock status");
    let IpcResult::AdblockStatus(status) = status else {
        panic!("unexpected adblock status response: {status:?}")
    };
    assert!(!status.enabled);
    assert_eq!(status.lists.len(), 1);
    assert_eq!(status.lists[0].domain_rules, 6);
    assert_eq!(status.network_rule_count, 1);
    assert_eq!(status.personal_allow_content, "bad.example\n");

    let shrunk = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceAdblockList {
            list_id: 42,
            name: "Test list".into(),
            license: "MIT".into(),
            category: "Test".into(),
            url: None,
            content: "only-one.example\n".into(),
        },
    )
    .expect("shrunken list response");
    let IpcResult::Error { message, .. } = shrunk else {
        panic!("shrinking a list by more than 80% must preserve the old version")
    };
    assert!(message.contains("shrank"), "{message}");

    let ack = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetAdblockListEnabled {
            list_id: 42,
            enabled: false,
        },
    )
    .expect("disable list");
    assert!(matches!(ack, IpcResult::Ack), "{ack:?}");
    let ack = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetPersonalAdblockList {
            allow: true,
            content: String::new(),
        },
    )
    .expect("clear personal allowlist");
    assert!(matches!(ack, IpcResult::Ack), "{ack:?}");
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::TestDomain {
            domain: "www.bad.example".into(),
        },
    )
    .expect("test disabled list domain");
    let IpcResult::DomainTest(result) = result else {
        panic!("unexpected domain test response: {result:?}")
    };
    assert_eq!(result.decision, "forwarded");

    let status = snm_ipc::request_with_namespace(namespace, IpcCommand::AdblockStatus)
        .expect("adblock status after list disable");
    let IpcResult::AdblockStatus(status) = status else {
        panic!("unexpected adblock status response: {status:?}")
    };
    assert!(!status.lists[0].enabled);

    let paused_until = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 60_000;
    let ack = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetAdblockPaused {
            paused_until_unix_ms: paused_until,
        },
    )
    .expect("pause adblock");
    assert!(matches!(ack, IpcResult::Ack), "{ack:?}");
    let status = snm_ipc::request_with_namespace(namespace, IpcCommand::AdblockStatus)
        .expect("paused adblock status");
    let IpcResult::AdblockStatus(status) = status else {
        panic!("unexpected adblock status response: {status:?}")
    };
    assert_eq!(status.paused_until_unix_ms, paused_until);
    let ack = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetAdblockPaused {
            paused_until_unix_ms: 0,
        },
    )
    .expect("resume adblock");
    assert!(matches!(ack, IpcResult::Ack), "{ack:?}");
    let ack = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetAdblockResolverOptions {
            blocked_answer: Some("nxdomain".into()),
            query_log_mode: Some("full".into()),
        },
    )
    .expect("set resolver options");
    assert!(matches!(ack, IpcResult::Ack), "{ack:?}");
    let status = snm_ipc::request_with_namespace(namespace, IpcCommand::AdblockStatus)
        .expect("resolver option status");
    let IpcResult::AdblockStatus(status) = status else {
        panic!("unexpected adblock status response: {status:?}")
    };
    assert_eq!(status.paused_until_unix_ms, 0);
    assert_eq!(status.blocked_answer, "Nxdomain");
    assert_eq!(status.query_log_mode, "Full");

    let encrypted = snm_core::EncryptedDnsConfig {
        enabled: true,
        protocol: snm_core::EncryptedDnsProtocol::Https,
        servers: vec![snm_core::EncryptedDnsServer {
            name: "unreachable integration resolver".into(),
            server_name: "dns.test".into(),
            address: std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 9)),
            path: "/dns-query".into(),
        }],
        exceptions: vec!["lan".into(), "corp.example".into()],
        allow_plain_fallback: true,
        ..Default::default()
    };
    let ack = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetEncryptedDnsConfig {
            config: encrypted.clone(),
        },
    )
    .expect("set encrypted dns config");
    assert!(matches!(ack, IpcResult::Ack), "{ack:?}");
    let captive_enabled = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetEncryptedDnsCaptivePortal { active: true },
    )
    .expect("captive portal state response");
    assert!(matches!(captive_enabled, IpcResult::Ack));
    let status = snm_ipc::request_with_namespace(namespace, IpcCommand::AdblockStatus)
        .expect("encrypted dns status");
    let IpcResult::AdblockStatus(status) = status else {
        panic!("unexpected adblock status response: {status:?}")
    };
    assert_eq!(
        status.encrypted_dns.protocol,
        snm_core::EncryptedDnsProtocol::Https
    );
    assert_eq!(status.encrypted_dns.exceptions.len(), 2);
    assert!(status.encrypted_dns.allow_plain_fallback);
    assert!(status.encrypted_dns.captive_portal_until_unix_ms > 0);
    let captive_test = snm_ipc::request_with_namespace(namespace, IpcCommand::TestEncryptedDns)
        .expect("captive encrypted dns test response");
    let IpcResult::EncryptedDnsTest { message } = captive_test else {
        panic!("captive-portal test should return an explicit result: {captive_test:?}");
    };
    assert!(
        message.contains("test not run") && message.contains("captive-portal mode"),
        "unexpected captive-portal test message: {message}"
    );
    let captive_cleared = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetEncryptedDnsCaptivePortal { active: false },
    )
    .expect("clear captive portal state");
    assert!(matches!(captive_cleared, IpcResult::Ack));
    let mut no_fallback = encrypted;
    no_fallback.allow_plain_fallback = false;
    let fallback_disabled = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetEncryptedDnsConfig {
            config: no_fallback,
        },
    )
    .expect("disable plaintext fallback");
    assert!(matches!(fallback_disabled, IpcResult::Ack));
    let unreachable_test = snm_ipc::request_with_namespace(namespace, IpcCommand::TestEncryptedDns)
        .expect("unreachable encrypted dns test response");
    assert!(
        matches!(unreachable_test, IpcResult::Error { .. }),
        "unreachable test resolver must fail honestly when fallback is disabled: {unreachable_test:?}"
    );

    let firewall_status = snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallStatus)
        .expect("firewall status");
    let IpcResult::FirewallStatus(firewall_status) = firewall_status else {
        panic!("unexpected firewall status response: {firewall_status:?}")
    };
    assert!(!firewall_status.enabled);
    assert_eq!(firewall_status.input_policy, "allow_all");

    let valid_rule = snm_core::FirewallRule {
        id: "block-test-range".into(),
        enabled: true,
        action: snm_core::RuleAction::Block,
        direction: snm_core::RuleDirection::Outbound,
        program: None,
        remote_host: Some("192.0.2.0/24".into()),
        remote_port: Some(443),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let prompts = snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallPrompts)
        .expect("firewall prompts response");
    assert!(matches!(prompts, IpcResult::FirewallPrompts { ref prompts } if prompts.is_empty()));
    let missing_prompt = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::DecideFirewallPrompt {
            id: "missing".into(),
            decision: snm_core::FirewallPromptDecision::once(false),
        },
    )
    .expect("missing prompt decision response");
    assert!(matches!(missing_prompt, IpcResult::Error { .. }));

    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceFirewallRules {
            rules: vec![valid_rule],
        },
    )
    .expect("replace firewall rules");
    let IpcResult::FirewallStatus(firewall_status) = response else {
        panic!("unexpected replace rules response: {response:?}")
    };
    assert_eq!(firewall_status.rule_count, 1);
    assert!(!firewall_status.active);

    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallInputPolicy {
            policy: "reject".into(),
        },
    )
    .expect("set firewall input policy");
    let IpcResult::FirewallStatus(firewall_status) = response else {
        panic!("unexpected input policy response: {response:?}")
    };
    assert_eq!(firewall_status.input_policy, "reject");
    assert_eq!(firewall_status.inbound_services.len(), 7);
    assert_eq!(firewall_status.inbound_service_count, 0);

    let mut services = firewall_status.inbound_services.clone();
    services
        .iter_mut()
        .find(|service| service.id == "ssh")
        .expect("ssh preset")
        .enabled = true;
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceFirewallInboundServices {
            services: services.clone(),
        },
    )
    .expect("replace inbound services");
    let IpcResult::FirewallStatus(firewall_status) = response else {
        panic!("unexpected inbound services response: {response:?}")
    };
    assert_eq!(firewall_status.inbound_service_count, 1);

    let mut duplicate_services = services;
    duplicate_services.push(duplicate_services[0].clone());
    let invalid = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceFirewallInboundServices {
            services: duplicate_services,
        },
    )
    .expect("duplicate inbound services response");
    assert!(matches!(invalid, IpcResult::Error { .. }));

    let mut invalid_rule = snm_core::FirewallRule {
        id: "bad-hostname".into(),
        enabled: true,
        action: snm_core::RuleAction::Block,
        direction: snm_core::RuleDirection::Outbound,
        program: None,
        remote_host: Some("bad host".into()),
        remote_port: None,
        protocol: None,
        ..Default::default()
    };
    invalid_rule.remote_port = Some(443);
    let invalid = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceFirewallRules {
            rules: vec![invalid_rule],
        },
    )
    .expect("invalid firewall rule response");
    assert!(matches!(invalid, IpcResult::Error { .. }));

    let ack =
        snm_ipc::request_with_namespace(namespace, IpcCommand::RemoveAdblockList { list_id: 42 })
            .expect("remove list");
    assert!(matches!(ack, IpcResult::Ack), "{ack:?}");
    let status = snm_ipc::request_with_namespace(namespace, IpcCommand::AdblockStatus)
        .expect("adblock status after list removal");
    let IpcResult::AdblockStatus(status) = status else {
        panic!("unexpected adblock status response: {status:?}")
    };
    assert!(status.lists.is_empty());
}

#[cfg(target_os = "linux")]
#[cfg(feature = "tls-inspection")]
#[test]
fn netns_quic_block_installs_without_tcp_transparent_redirect() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let mut config = snm_core::TlsInspectionConfig {
        enabled: true,
        proxy_port: 0,
        quic_mode: snm_core::TlsQuicMode::Block,
        scope: vec![snm_core::TlsInspectionScopeEntry {
            id: "docs".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetTlsInspectionConfig {
            config: config.clone(),
        },
    )
    .expect("set TLS QUIC-blocking config");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert!(status.proxy_running, "{}", status.last_error);
    assert!(!status.transparent_active);
    assert!(
        !status.last_error.contains("unavailable"),
        "{}",
        status.last_error
    );
    let output = Command::new("nft")
        .args(["list", "table", "inet", "spacenetmon_tls"])
        .output()
        .expect("list TLS nft table");
    assert!(
        output.status.success(),
        "nft list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let table = String::from_utf8_lossy(&output.stdout);
    assert!(table.contains("chain quic_output"), "{table}");
    assert!(table.contains("udp dport 443"), "{table}");
    assert!(!table.contains("redirect to"), "{table}");

    config.enabled = false;
    let result =
        snm_ipc::request_with_namespace(namespace, IpcCommand::SetTlsInspectionConfig { config })
            .expect("disable TLS QUIC-blocking config");
    assert!(matches!(result, IpcResult::TlsInspectionStatus(_)));
    let output = Command::new("nft")
        .args(["list", "table", "inet", "spacenetmon_tls"])
        .output()
        .expect("check TLS nft table cleanup");
    assert!(!output.status.success(), "TLS nft table was not removed");
}

#[cfg(feature = "tls-inspection")]
#[cfg(target_os = "linux")]
#[test]
fn netns_transparent_application_block_uses_local_process_attribution() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "add", "dummytlsapp0", "type", "dummy"],
        vec!["addr", "add", "198.51.100.2/24", "dev", "dummytlsapp0"],
        vec!["link", "set", "dummytlsapp0", "up"],
    ] {
        let output = Command::new("ip")
            .args(&args)
            .output()
            .expect("run ip in test namespace");
        assert!(
            output.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let echo = std::net::TcpListener::bind((std::net::Ipv4Addr::new(198, 51, 100, 2), 443))
        .expect("bind namespace echo server");
    let (accepted_tx, accepted_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if echo.accept().is_ok() {
            let _ = accepted_tx.send(());
        }
    });

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let executable = std::env::current_exe()
        .unwrap()
        .canonicalize()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let mut config = snm_core::TlsInspectionConfig {
        enabled: true,
        proxy_port: 0,
        transparent_enabled: true,
        scope: vec![snm_core::TlsInspectionScopeEntry {
            id: "app".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Application,
            action: snm_core::TlsInspectionAction::Block,
            value: executable,
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetTlsInspectionConfig {
            config: config.clone(),
        },
    )
    .expect("set transparent application-scope TLS config");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert!(status.proxy_running, "{}", status.last_error);
    assert!(status.transparent_active, "{}", status.last_error);

    let mut client = std::net::TcpStream::connect((std::net::Ipv4Addr::new(198, 51, 100, 2), 443))
        .expect("connect through transparent redirect");
    client
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    use std::io::{Read, Write};
    client
        .write_all(&[0x16, 0x03, 0x01, 0, 0])
        .expect("write TLS-shaped record");
    let mut byte = [0u8; 1];
    match client.read(&mut byte) {
        Ok(0) => {}
        Ok(n) => panic!("blocked transparent flow unexpectedly produced {n} byte(s)"),
        Err(e)
            if e.kind() == std::io::ErrorKind::ConnectionReset
                || e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        Err(e) => panic!("blocked transparent flow failed unexpectedly: {e}"),
    }
    assert!(
        accepted_rx
            .recv_timeout(Duration::from_millis(400))
            .is_err(),
        "blocked application flow reached the original destination"
    );

    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let result = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
            .expect("read transparent TLS status");
        let IpcResult::TlsInspectionStatus(status) = result else {
            panic!("unexpected TLS status response: {result:?}")
        };
        if status.blocked_total >= 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "application-scoped transparent flow was not blocked: {status:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(client);

    config.enabled = false;
    let result =
        snm_ipc::request_with_namespace(namespace, IpcCommand::SetTlsInspectionConfig { config })
            .expect("disable transparent TLS config");
    assert!(matches!(result, IpcResult::TlsInspectionStatus(_)));
}

#[cfg(feature = "tls-inspection")]
#[cfg(target_os = "linux")]
#[test]
fn netns_transparent_non_tls_traffic_passes_through_original_destination() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "add", "dummytls0", "type", "dummy"],
        vec!["addr", "add", "198.51.100.1/24", "dev", "dummytls0"],
        vec!["link", "set", "dummytls0", "up"],
    ] {
        let output = Command::new("ip")
            .args(&args)
            .output()
            .expect("run ip in test namespace");
        assert!(
            output.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let echo = std::net::TcpListener::bind((std::net::Ipv4Addr::new(198, 51, 100, 1), 443))
        .expect("bind namespace echo server");
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut stream, _) = echo.accept().expect("accept redirected echo connection");
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).expect("read echo payload");
        stream.write_all(&buf).expect("write echo payload");
    });

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let mut config = snm_core::TlsInspectionConfig {
        enabled: true,
        proxy_port: 0,
        transparent_enabled: true,
        scope: vec![snm_core::TlsInspectionScopeEntry {
            id: "docs".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetTlsInspectionConfig {
            config: config.clone(),
        },
    )
    .expect("set transparent TLS config");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert!(status.proxy_running, "{}", status.last_error);
    assert!(status.transparent_active, "{}", status.last_error);

    let mut client = std::net::TcpStream::connect((std::net::Ipv4Addr::new(198, 51, 100, 1), 443))
        .expect("connect through transparent redirect");
    client
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    use std::io::{Read, Write};
    client.write_all(b"ping").expect("write non-TLS payload");
    let mut echoed = [0u8; 4];
    client
        .read_exact(&mut echoed)
        .expect("non-TLS payload must pass through transparent redirection");
    assert_eq!(&echoed, b"ping");
    drop(client);

    let result = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
        .expect("read transparent TLS status");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert_eq!(
        status.passed_through_total, 1,
        "redirected non-TLS flow did not pass through the proxy: {status:?}"
    );

    config.enabled = false;
    let result =
        snm_ipc::request_with_namespace(namespace, IpcCommand::SetTlsInspectionConfig { config })
            .expect("disable transparent TLS config");
    assert!(matches!(result, IpcResult::TlsInspectionStatus(_)));
}

#[cfg(feature = "tls-inspection")]
#[cfg(target_os = "linux")]
#[test]
fn netns_transparent_ipv6_non_tls_traffic_passes_through_original_destination() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "add", "dummytlsv60", "type", "dummy"],
        vec![
            "addr",
            "add",
            "2001:db8::1/64",
            "dev",
            "dummytlsv60",
            "nodad",
        ],
        vec!["link", "set", "dummytlsv60", "up"],
    ] {
        let output = Command::new("ip")
            .args(&args)
            .output()
            .expect("run ip in test namespace");
        assert!(
            output.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let echo =
        std::net::TcpListener::bind(("2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap(), 443))
            .expect("bind namespace IPv6 echo server");
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut stream, _) = echo
            .accept()
            .expect("accept redirected IPv6 echo connection");
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).expect("read IPv6 echo payload");
        stream.write_all(&buf).expect("write IPv6 echo payload");
    });

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let mut config = snm_core::TlsInspectionConfig {
        enabled: true,
        proxy_port: 0,
        transparent_enabled: true,
        scope: vec![snm_core::TlsInspectionScopeEntry {
            id: "docs".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetTlsInspectionConfig {
            config: config.clone(),
        },
    )
    .expect("set transparent IPv6 TLS config");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert!(status.proxy_running, "{}", status.last_error);
    assert!(status.transparent_active, "{}", status.last_error);

    let mut client =
        std::net::TcpStream::connect(("2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap(), 443))
            .expect("connect through transparent IPv6 redirect");
    client
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    use std::io::{Read, Write};
    client
        .write_all(b"ping")
        .expect("write IPv6 non-TLS payload");
    let mut echoed = [0u8; 4];
    client
        .read_exact(&mut echoed)
        .expect("IPv6 non-TLS payload must pass through transparent redirection");
    assert_eq!(&echoed, b"ping");
    drop(client);

    let result = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
        .expect("read transparent IPv6 TLS status");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert_eq!(
        status.passed_through_total, 1,
        "redirected IPv6 non-TLS flow did not pass through the proxy: {status:?}"
    );

    config.enabled = false;
    let result =
        snm_ipc::request_with_namespace(namespace, IpcCommand::SetTlsInspectionConfig { config })
            .expect("disable transparent IPv6 TLS config");
    assert!(matches!(result, IpcResult::TlsInspectionStatus(_)));
}

#[cfg(feature = "tls-inspection")]
#[cfg(target_os = "linux")]
#[test]
fn netns_transparent_ipv6_application_block_uses_local_process_attribution() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "add", "dummytlsv6app0", "type", "dummy"],
        vec![
            "addr",
            "add",
            "2001:db8::2/64",
            "dev",
            "dummytlsv6app0",
            "nodad",
        ],
        vec!["link", "set", "dummytlsv6app0", "up"],
    ] {
        let output = Command::new("ip")
            .args(&args)
            .output()
            .expect("run ip in test namespace");
        assert!(
            output.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let echo =
        std::net::TcpListener::bind(("2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap(), 443))
            .expect("bind namespace IPv6 echo server");
    let (accepted_tx, accepted_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if echo.accept().is_ok() {
            let _ = accepted_tx.send(());
        }
    });

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let executable = std::env::current_exe()
        .unwrap()
        .canonicalize()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let mut config = snm_core::TlsInspectionConfig {
        enabled: true,
        proxy_port: 0,
        transparent_enabled: true,
        scope: vec![snm_core::TlsInspectionScopeEntry {
            id: "app".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Application,
            action: snm_core::TlsInspectionAction::Block,
            value: executable,
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetTlsInspectionConfig {
            config: config.clone(),
        },
    )
    .expect("set transparent IPv6 application-scope TLS config");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert!(status.proxy_running, "{}", status.last_error);
    assert!(status.transparent_active, "{}", status.last_error);

    let mut client =
        std::net::TcpStream::connect(("2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap(), 443))
            .expect("connect through transparent IPv6 redirect");
    client
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    use std::io::{Read, Write};
    client
        .write_all(&[0x16, 0x03, 0x01, 0, 0])
        .expect("write TLS-shaped IPv6 record");
    let mut byte = [0u8; 1];
    match client.read(&mut byte) {
        Ok(0) => {}
        Ok(n) => panic!("blocked transparent IPv6 flow unexpectedly produced {n} byte(s)"),
        Err(e)
            if e.kind() == std::io::ErrorKind::ConnectionReset
                || e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        Err(e) => panic!("blocked transparent IPv6 flow failed unexpectedly: {e}"),
    }
    assert!(
        accepted_rx
            .recv_timeout(Duration::from_millis(400))
            .is_err(),
        "blocked IPv6 application flow reached the original destination"
    );

    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let result = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
            .expect("read transparent IPv6 TLS status");
        let IpcResult::TlsInspectionStatus(status) = result else {
            panic!("unexpected TLS status response: {result:?}")
        };
        if status.blocked_total >= 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "application-scoped transparent IPv6 flow was not blocked: {status:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(client);

    config.enabled = false;
    let result =
        snm_ipc::request_with_namespace(namespace, IpcCommand::SetTlsInspectionConfig { config })
            .expect("disable transparent IPv6 TLS config");
    assert!(matches!(result, IpcResult::TlsInspectionStatus(_)));
}

#[cfg(feature = "tls-inspection")]
#[cfg(target_os = "linux")]
#[test]
fn netns_transparent_redirect_is_not_partially_installed_without_ipv6_listener() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    let output = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .output()
        .expect("enable namespace loopback");
    assert!(
        output.status.success(),
        "ip link set lo up failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let _occupied_ipv6_port = std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 18080))
        .expect("occupy IPv6 proxy test port");

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let mut config = snm_core::TlsInspectionConfig {
        enabled: true,
        proxy_port: 18080,
        transparent_enabled: true,
        scope: vec![snm_core::TlsInspectionScopeEntry {
            id: "docs".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetTlsInspectionConfig {
            config: config.clone(),
        },
    )
    .expect("set transparent TLS config with occupied IPv6 port");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert!(status.proxy_running, "{}", status.last_error);
    assert!(!status.transparent_active, "{status:?}");
    assert!(
        status.last_error.contains("IPv6 loopback proxy listener")
            && status
                .last_error
                .contains("no partial IPv4-only redirection"),
        "{}",
        status.last_error
    );
    let output = Command::new("nft")
        .args(["list", "table", "inet", "spacenetmon_tls"])
        .output()
        .expect("check TLS nft table absence");
    assert!(
        !output.status.success(),
        "partial TLS nft table was installed without an IPv6 listener"
    );

    config.quic_mode = snm_core::TlsQuicMode::Block;
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetTlsInspectionConfig {
            config: config.clone(),
        },
    )
    .expect("set QUIC block with occupied IPv6 transparent port");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert!(status.proxy_running, "{}", status.last_error);
    assert!(!status.transparent_active, "{status:?}");
    let output = Command::new("nft")
        .args(["list", "table", "inet", "spacenetmon_tls"])
        .output()
        .expect("list QUIC-only TLS nft table");
    assert!(
        output.status.success(),
        "QUIC-only table was not installed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let table = String::from_utf8_lossy(&output.stdout);
    assert!(table.contains("udp dport 443"), "{table}");
    assert!(!table.contains("redirect to"), "{table}");

    config.enabled = false;
    let result =
        snm_ipc::request_with_namespace(namespace, IpcCommand::SetTlsInspectionConfig { config })
            .expect("disable transparent TLS config");
    assert!(matches!(result, IpcResult::TlsInspectionStatus(_)));
}

#[cfg(feature = "tls-inspection")]
#[cfg(target_os = "linux")]
#[test]
fn netns_lan_explicit_proxy_acl_rebind_and_udp443_fallback() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    fn run(args: &[&str]) {
        let output = Command::new(args[0])
            .args(&args[1..])
            .output()
            .unwrap_or_else(|e| panic!("run {}: {e}", args.join(" ")));
        assert!(
            output.status.success(),
            "{} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fn run_in_namespace(pid: u32, args: &[&str]) {
        let pid = pid.to_string();
        let mut full = vec!["-t", pid.as_str(), "-n"];
        full.extend_from_slice(args);
        let output = Command::new("nsenter")
            .args(&full)
            .output()
            .unwrap_or_else(|e| panic!("run nsenter {}: {e}", full.join(" ")));
        assert!(
            output.status.success(),
            "nsenter {} failed: {}",
            full.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fn wait_for_network_namespace(pid: u32) {
        let child_ns = format!("/proc/{pid}/ns/net");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let (Ok(child), Ok(parent)) = (
                std::fs::read_link(&child_ns),
                std::fs::read_link("/proc/self/ns/net"),
            ) && child != parent
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("network namespace for pid {pid} did not become ready");
    }
    fn client_shell(pid: u32, command: &str) -> std::process::Output {
        let pid = pid.to_string();
        Command::new("nsenter")
            .args(["-t", pid.as_str(), "-n", "sh", "-c", command])
            .output()
            .expect("run client namespace shell command")
    }
    fn proxy_round_trip(pid: u32, echo_port: u16, source: Option<&str>) -> String {
        let source_flag = source
            .map(|source| format!("-s {source} "))
            .unwrap_or_default();
        let command = format!(
            "printf 'CONNECT 127.0.0.1:{echo_port} HTTP/1.1\\r\\n\\r\\nping' | timeout 4 nc -w 2 {source_flag}192.168.230.1 18081 2>/dev/null || true"
        );
        String::from_utf8_lossy(&client_shell(pid, &command).stdout).to_string()
    }
    fn udp_round_trip(pid: u32, source: &str) -> String {
        let command = format!(
            "printf ping | timeout 3 nc -u -w 1 -s {source} 198.51.100.20 443 2>/dev/null || true"
        );
        String::from_utf8_lossy(&client_shell(pid, &command).stdout).to_string()
    }

    run(&["ip", "link", "set", "lo", "up"]);
    let client_ns = ChildProcess::spawn("unshare", &["-n", "sleep", "90"]);
    let server_ns = ChildProcess::spawn("unshare", &["-n", "sleep", "90"]);
    wait_for_network_namespace(client_ns.pid());
    wait_for_network_namespace(server_ns.pid());
    let client_pid = client_ns.pid().to_string();
    let server_pid = server_ns.pid().to_string();
    run(&[
        "ip",
        "link",
        "add",
        "veth-xp-rcli",
        "type",
        "veth",
        "peer",
        "name",
        "veth-xp-cli",
    ]);
    run(&[
        "ip",
        "link",
        "add",
        "veth-xp-rsrv",
        "type",
        "veth",
        "peer",
        "name",
        "veth-xp-srv",
    ]);
    run(&[
        "ip",
        "link",
        "set",
        "veth-xp-cli",
        "netns",
        client_pid.as_str(),
    ]);
    run(&[
        "ip",
        "link",
        "set",
        "veth-xp-srv",
        "netns",
        server_pid.as_str(),
    ]);
    for args in [
        vec![
            "ip",
            "addr",
            "add",
            "192.168.230.1/24",
            "dev",
            "veth-xp-rcli",
        ],
        vec![
            "ip",
            "addr",
            "add",
            "198.51.100.1/24",
            "dev",
            "veth-xp-rsrv",
        ],
        vec!["ip", "link", "set", "veth-xp-rcli", "up"],
        vec!["ip", "link", "set", "veth-xp-rsrv", "up"],
    ] {
        run(&args);
    }
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").expect("enable IPv4 forwarding");
    for (pid, commands) in [
        (
            client_ns.pid(),
            vec![
                vec!["ip", "link", "set", "lo", "up"],
                vec![
                    "ip",
                    "addr",
                    "add",
                    "192.168.230.2/24",
                    "dev",
                    "veth-xp-cli",
                ],
                vec![
                    "ip",
                    "addr",
                    "add",
                    "192.168.230.9/24",
                    "dev",
                    "veth-xp-cli",
                ],
                vec!["ip", "link", "set", "veth-xp-cli", "up"],
                vec!["ip", "route", "add", "default", "via", "192.168.230.1"],
            ],
        ),
        (
            server_ns.pid(),
            vec![
                vec!["ip", "link", "set", "lo", "up"],
                vec![
                    "ip",
                    "addr",
                    "add",
                    "198.51.100.20/24",
                    "dev",
                    "veth-xp-srv",
                ],
                vec!["ip", "link", "set", "veth-xp-srv", "up"],
                vec!["ip", "route", "add", "default", "via", "198.51.100.1"],
            ],
        ),
    ] {
        for args in commands {
            run_in_namespace(pid, &args);
        }
    }
    let _udp_echo = ChildProcess::spawn(
        "nsenter",
        &[
            "-t",
            server_pid.as_str(),
            "-n",
            "socat",
            "UDP4-LISTEN:443,bind=198.51.100.20,fork,reuseaddr",
            "ECHO",
        ],
    );

    let echo = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("bind LAN proxy target echo server");
    let echo_port = echo.local_addr().unwrap().port();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut stream, _) = echo.accept().expect("accept LAN proxy target connection");
        let mut buf = [0u8; 4];
        stream
            .read_exact(&mut buf)
            .expect("read LAN proxy echo payload");
        stream
            .write_all(&buf)
            .expect("write LAN proxy echo payload");
    });

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let mut config = snm_core::TlsInspectionConfig {
        enabled: true,
        proxy_port: 0,
        lan_proxy: snm_core::TlsLanProxyConfig {
            enabled: true,
            port: 18081,
            bindings: vec![snm_core::TlsLanProxyBinding {
                interface: "veth-xp-rcli".into(),
                address: "192.168.230.1".into(),
            }],
            allowed_sources: vec!["192.168.230.2".into()],
            block_udp443_fallback: true,
            exposure_acknowledged: true,
        },
        ..Default::default()
    };
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetTlsInspectionConfig {
            config: config.clone(),
        },
    )
    .expect("set LAN explicit proxy config");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert!(status.proxy_running, "{}", status.last_error);

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let result = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
            .expect("read LAN explicit proxy status");
        let IpcResult::TlsInspectionStatus(status) = result else {
            panic!("unexpected TLS status response: {result:?}")
        };
        if status
            .lan_proxy_endpoints
            .iter()
            .any(|endpoint| endpoint.contains("192.168.230.1:18081"))
        {
            assert_eq!(status.lan_proxy_endpoints.len(), 1, "{status:?}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "LAN explicit proxy exact-address listener did not become active: {status:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let authorized = proxy_round_trip(client_ns.pid(), echo_port, Some("192.168.230.2"));
    assert!(
        authorized.contains(" 200") && authorized.ends_with("ping"),
        "authorized LAN CONNECT did not reach the existing proxy pipeline: {authorized:?}"
    );
    let unauthorized = proxy_round_trip(client_ns.pid(), echo_port, Some("192.168.230.9"));
    assert!(
        unauthorized.is_empty(),
        "unauthorized LAN peer received a proxy response oracle: {unauthorized:?}"
    );
    let result = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
        .expect("read LAN ACL rejection status");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert_eq!(
        status.lan_proxy_rejected_total, 0,
        "Linux input restrictions should drop the unauthorized peer before the daemon ACL path: {status:?}"
    );

    assert_eq!(
        udp_round_trip(client_ns.pid(), "192.168.230.2"),
        "",
        "configured LAN proxy source still reached forwarded UDP/443"
    );
    assert!(
        udp_round_trip(client_ns.pid(), "192.168.230.9").contains("ping"),
        "unconfigured LAN source was broadened into UDP/443 fallback blocking"
    );
    let script = std::fs::read_to_string(daemon.state_dir.join("tls-redirect.nft"))
        .expect("read LAN UDP fallback nft script");
    assert!(script.contains("chain lan_proxy_input"), "{script}");
    assert!(
        script.contains("ip daddr { 192.168.230.1 } ip saddr != { 192.168.230.2 } tcp dport 18081"),
        "{script}"
    );
    assert!(script.contains("chain lan_udp443_forward"), "{script}");
    assert!(
        script.contains("ip saddr { 192.168.230.2 } udp dport 443"),
        "{script}"
    );
    assert!(!script.contains("192.168.230.9"), "{script}");

    run(&[
        "ip",
        "addr",
        "del",
        "192.168.230.1/24",
        "dev",
        "veth-xp-rcli",
    ]);
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let result = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
            .expect("read LAN proxy interface-loss status");
        let IpcResult::TlsInspectionStatus(status) = result else {
            panic!("unexpected TLS status response: {result:?}")
        };
        if status.lan_proxy_endpoints.is_empty()
            && status.lan_proxy_status.contains("not currently assigned")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "LAN proxy did not close its listener after interface/address loss: {status:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    run(&[
        "ip",
        "addr",
        "add",
        "192.168.230.1/24",
        "dev",
        "veth-xp-rcli",
    ]);
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let result = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
            .expect("read LAN proxy rebind status");
        let IpcResult::TlsInspectionStatus(status) = result else {
            panic!("unexpected TLS status response: {result:?}")
        };
        if status
            .lan_proxy_endpoints
            .iter()
            .any(|endpoint| endpoint.contains("192.168.230.1:18081"))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "LAN proxy did not rebind after its exact interface/address returned: {status:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    config.enabled = false;
    let result =
        snm_ipc::request_with_namespace(namespace, IpcCommand::SetTlsInspectionConfig { config })
            .expect("disable LAN explicit proxy config");
    assert!(matches!(result, IpcResult::TlsInspectionStatus(_)));
    let output = Command::new("nft")
        .args(["list", "table", "inet", "spacenetmon_tls"])
        .output()
        .expect("check LAN TLS nft table cleanup");
    assert!(
        !output.status.success(),
        "LAN UDP/443 fallback nft table was not removed"
    );
}

#[cfg(feature = "tls-inspection")]
#[cfg(target_os = "linux")]
#[test]
fn netns_forwarded_device_transparent_redirect_passes_through_ipv4_and_ipv6() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    fn run(args: &[&str]) {
        let output = Command::new(args[0])
            .args(&args[1..])
            .output()
            .unwrap_or_else(|e| panic!("run {}: {e}", args.join(" ")));
        assert!(
            output.status.success(),
            "{} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fn run_in_namespace(pid: u32, args: &[&str]) {
        let pid = pid.to_string();
        let mut full = vec!["-t", pid.as_str(), "-n"];
        full.extend_from_slice(args);
        let output = Command::new("nsenter")
            .args(&full)
            .output()
            .unwrap_or_else(|e| panic!("run nsenter {}: {e}", full.join(" ")));
        assert!(
            output.status.success(),
            "nsenter {} failed: {}",
            full.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fn udp_round_trip(pid: u32, source: &str) -> String {
        let pid = pid.to_string();
        // The payload starts with a QUIC long-header byte (0xC3) so the scoped
        // UDP/443 gate queues it for the configured source; the bytes are not
        // a decodable Initial, so the classifier drops the packet fail-safe.
        let command = format!(
            "printf '\\303ping' | timeout 2 nc -u -w 1 -s {source} 203.0.113.20 443 2>/dev/null || true"
        );
        let output = Command::new("nsenter")
            .args(["-t", pid.as_str(), "-n", "sh", "-c", command.as_str()])
            .output()
            .expect("run namespace UDP client");
        String::from_utf8_lossy(&output.stdout).to_string()
    }
    fn echo_round_trip(pid: u32, ipv6: bool, source: Option<&str>) -> String {
        let pid = pid.to_string();
        let command = match (ipv6, source) {
            (false, None) => "printf ping | nc -w 3 203.0.113.20 443".to_string(),
            (false, Some(source)) => {
                format!("printf ping | nc -w 3 -s {source} 203.0.113.20 443")
            }
            (true, None) => "printf ping | nc -6 -w 3 2001:db8:2::20 443".to_string(),
            (true, Some(source)) => {
                format!("printf ping | nc -6 -w 3 -s {source} 2001:db8:2::20 443")
            }
        };
        let output = Command::new("nsenter")
            .args(["-t", pid.as_str(), "-n", "sh", "-c", command.as_str()])
            .output()
            .expect("run namespace client");
        assert!(
            output.status.success(),
            "namespace client failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).to_string()
    }

    run(&["ip", "link", "set", "lo", "up"]);
    fn wait_for_network_namespace(pid: u32) {
        let child_ns = format!("/proc/{pid}/ns/net");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let (Ok(child), Ok(parent)) = (
                std::fs::read_link(&child_ns),
                std::fs::read_link("/proc/self/ns/net"),
            ) && child != parent
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("network namespace for pid {pid} did not become ready");
    }

    let client_ns = ChildProcess::spawn("unshare", &["-n", "sleep", "60"]);
    let server_ns = ChildProcess::spawn("unshare", &["-n", "sleep", "60"]);
    wait_for_network_namespace(client_ns.pid());
    wait_for_network_namespace(server_ns.pid());
    let client_pid = client_ns.pid().to_string();
    let server_pid = server_ns.pid().to_string();
    run(&[
        "ip",
        "link",
        "add",
        "veth-rcli",
        "type",
        "veth",
        "peer",
        "name",
        "veth-cli",
    ]);
    run(&[
        "ip",
        "link",
        "add",
        "veth-rsrv",
        "type",
        "veth",
        "peer",
        "name",
        "veth-srv",
    ]);
    run(&[
        "ip",
        "link",
        "set",
        "veth-cli",
        "netns",
        client_pid.as_str(),
    ]);
    run(&[
        "ip",
        "link",
        "set",
        "veth-srv",
        "netns",
        server_pid.as_str(),
    ]);
    for args in [
        vec!["ip", "addr", "add", "192.0.2.1/24", "dev", "veth-rcli"],
        vec!["ip", "addr", "add", "203.0.113.1/24", "dev", "veth-rsrv"],
        vec![
            "ip",
            "-6",
            "addr",
            "add",
            "2001:db8:1::1/64",
            "dev",
            "veth-rcli",
            "nodad",
        ],
        vec![
            "ip",
            "-6",
            "addr",
            "add",
            "2001:db8:2::1/64",
            "dev",
            "veth-rsrv",
            "nodad",
        ],
        vec!["ip", "link", "set", "veth-rcli", "up"],
        vec!["ip", "link", "set", "veth-rsrv", "up"],
    ] {
        run(&args);
    }
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").expect("enable IPv4 forwarding");
    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").expect("enable IPv6 forwarding");
    for (pid, args) in [
        (
            client_pid.clone(),
            vec![
                vec!["ip", "link", "set", "lo", "up"],
                vec!["ip", "addr", "add", "192.0.2.10/24", "dev", "veth-cli"],
                vec!["ip", "addr", "add", "192.0.2.11/24", "dev", "veth-cli"],
                vec![
                    "ip",
                    "-6",
                    "addr",
                    "add",
                    "2001:db8:1::10/64",
                    "dev",
                    "veth-cli",
                    "nodad",
                ],
                vec!["ip", "link", "set", "veth-cli", "up"],
                vec!["ip", "route", "add", "default", "via", "192.0.2.1"],
                vec![
                    "ip",
                    "-6",
                    "route",
                    "add",
                    "default",
                    "via",
                    "2001:db8:1::1",
                ],
            ],
        ),
        (
            server_pid.clone(),
            vec![
                vec!["ip", "link", "set", "lo", "up"],
                vec!["ip", "addr", "add", "203.0.113.20/24", "dev", "veth-srv"],
                vec![
                    "ip",
                    "-6",
                    "addr",
                    "add",
                    "2001:db8:2::20/64",
                    "dev",
                    "veth-srv",
                    "nodad",
                ],
                vec!["ip", "link", "set", "veth-srv", "up"],
                vec!["ip", "route", "add", "default", "via", "203.0.113.1"],
                vec![
                    "ip",
                    "-6",
                    "route",
                    "add",
                    "default",
                    "via",
                    "2001:db8:2::1",
                ],
            ],
        ),
    ] {
        for args in args {
            run_in_namespace(pid.parse().unwrap(), &args);
        }
    }
    let _echo4 = ChildProcess::spawn(
        "nsenter",
        &[
            "-t",
            server_pid.as_str(),
            "-n",
            "socat",
            "TCP-LISTEN:443,bind=203.0.113.20,fork,reuseaddr",
            "ECHO",
        ],
    );
    let _echo6 = ChildProcess::spawn(
        "nsenter",
        &[
            "-t",
            server_pid.as_str(),
            "-n",
            "socat",
            "TCP6-LISTEN:443,bind=[2001:db8:2::20],fork,reuseaddr",
            "ECHO",
        ],
    );
    let _udp_echo4 = ChildProcess::spawn(
        "nsenter",
        &[
            "-t",
            server_pid.as_str(),
            "-n",
            "socat",
            "UDP4-LISTEN:443,bind=203.0.113.20,fork,reuseaddr",
            "ECHO",
        ],
    );
    std::thread::sleep(Duration::from_millis(300));

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let mut config = snm_core::TlsInspectionConfig {
        enabled: true,
        proxy_port: 0,
        transparent_enabled: true,
        quic_mode: snm_core::TlsQuicMode::Block,
        forwarded_devices: vec!["192.0.2.10".into(), "2001:db8:1::/64".into()],
        scope: vec![snm_core::TlsInspectionScopeEntry {
            id: "docs".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetTlsInspectionConfig {
            config: config.clone(),
        },
    )
    .expect("set forwarded transparent TLS config");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert!(status.proxy_running, "{}", status.last_error);
    assert!(status.transparent_active, "{}", status.last_error);
    assert!(status.forwarded_active, "{}", status.last_error);

    assert_eq!(udp_round_trip(client_ns.pid(), "192.0.2.10"), "");
    // The unconfigured source is not queued or redirected at all; its
    // long-header-looking payload echoes straight through the UDP listener.
    assert!(udp_round_trip(client_ns.pid(), "192.0.2.11").contains("ping"));
    assert_eq!(echo_round_trip(client_ns.pid(), false, None), "ping");
    assert_eq!(echo_round_trip(client_ns.pid(), true, None), "ping");
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let result = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
            .expect("read forwarded transparent TLS status");
        let IpcResult::TlsInspectionStatus(status) = result else {
            panic!("unexpected TLS status response: {result:?}")
        };
        if status.passed_through_total >= 2 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "redirected forwarded IPv4/IPv6 flows did not pass through the proxy: {status:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let script = std::fs::read_to_string(daemon.state_dir.join("tls-redirect.nft"))
        .expect("read forwarded redirect script");
    let forwarded_port = script
        .lines()
        .find(|line| {
            line.contains(" ip saddr ") && line.contains(" tcp dport ") && line.ends_with(" accept")
        })
        .and_then(|line| {
            line.split(" tcp dport ")
                .nth(1)?
                .split_whitespace()
                .next()?
                .parse::<u16>()
                .ok()
        })
        .expect("forwarded transparent-only proxy port in nft script");
    assert_ne!(forwarded_port, 0);
    let direct = Command::new("nsenter")
        .args([
            "-t",
            client_pid.as_str(),
            "-n",
            "sh",
            "-c",
            format!(
                "printf 'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n' | nc -w 1 192.0.2.1 {forwarded_port}"
            )
            .as_str(),
        ])
        .output()
        .expect("probe direct access to forwarded listener");
    assert!(
        direct.stdout.is_empty(),
        "forwarded transparent-only listener answered a direct CONNECT request: {}",
        String::from_utf8_lossy(&direct.stdout)
    );

    assert_eq!(
        echo_round_trip(client_ns.pid(), false, Some("192.0.2.11")),
        "ping"
    );
    std::thread::sleep(Duration::from_millis(250));
    let result = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
        .expect("read source-scoped TLS status");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert_eq!(
        status.passed_through_total, 2,
        "unconfigured forwarded source was redirected through the proxy: {status:?}"
    );

    config.enabled = false;
    let result =
        snm_ipc::request_with_namespace(namespace, IpcCommand::SetTlsInspectionConfig { config })
            .expect("disable forwarded transparent TLS config");
    assert!(matches!(result, IpcResult::TlsInspectionStatus(_)));
}

#[cfg(feature = "tls-inspection")]
#[cfg(target_os = "linux")]
#[test]
fn netns_forwarded_device_interface_and_mac_pins_are_enforced() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    fn run(args: &[&str]) {
        let output = Command::new(args[0])
            .args(&args[1..])
            .output()
            .unwrap_or_else(|e| panic!("run {}: {e}", args.join(" ")));
        assert!(
            output.status.success(),
            "{} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fn run_capture_in_namespace(pid: u32, args: &[&str]) -> String {
        let pid = pid.to_string();
        let mut full = vec!["-t", pid.as_str(), "-n"];
        full.extend_from_slice(args);
        let output = Command::new("nsenter")
            .args(&full)
            .output()
            .unwrap_or_else(|e| panic!("run nsenter {}: {e}", full.join(" ")));
        assert!(
            output.status.success(),
            "nsenter {} failed: {}",
            full.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).to_string()
    }
    fn run_in_namespace(pid: u32, args: &[&str]) {
        run_capture_in_namespace(pid, args);
    }
    fn wait_for_network_namespace(pid: u32) {
        let child_ns = format!("/proc/{pid}/ns/net");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let (Ok(child), Ok(parent)) = (
                std::fs::read_link(&child_ns),
                std::fs::read_link("/proc/self/ns/net"),
            ) && child != parent
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("network namespace for pid {pid} did not become ready");
    }
    fn echo_round_trip(pid: u32) -> String {
        let pid = pid.to_string();
        let output = Command::new("nsenter")
            .args([
                "-t",
                pid.as_str(),
                "-n",
                "sh",
                "-c",
                "printf ping | nc -w 3 -s 192.0.2.10 203.0.113.20 443",
            ])
            .output()
            .expect("run namespace client");
        assert!(
            output.status.success(),
            "namespace client failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).to_string()
    }
    fn set_config(namespace: &str, config: &snm_core::TlsInspectionConfig) -> IpcResult {
        snm_ipc::request_with_namespace(
            namespace,
            IpcCommand::SetTlsInspectionConfig {
                config: config.clone(),
            },
        )
        .expect("set TLS config")
    }
    fn passed_through(namespace: &str) -> u64 {
        let result = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
            .expect("read TLS status");
        let IpcResult::TlsInspectionStatus(status) = result else {
            panic!("unexpected TLS status response: {result:?}")
        };
        status.passed_through_total
    }

    run(&["ip", "link", "set", "lo", "up"]);
    let client_ns = ChildProcess::spawn("unshare", &["-n", "sleep", "60"]);
    let server_ns = ChildProcess::spawn("unshare", &["-n", "sleep", "60"]);
    wait_for_network_namespace(client_ns.pid());
    wait_for_network_namespace(server_ns.pid());
    let client_pid = client_ns.pid().to_string();
    let server_pid = server_ns.pid().to_string();
    run(&[
        "ip",
        "link",
        "add",
        "veth-pcli",
        "type",
        "veth",
        "peer",
        "name",
        "veth-cli-p",
    ]);
    run(&[
        "ip",
        "link",
        "add",
        "veth-psrv",
        "type",
        "veth",
        "peer",
        "name",
        "veth-srv-p",
    ]);
    run(&[
        "ip",
        "link",
        "set",
        "veth-cli-p",
        "netns",
        client_pid.as_str(),
    ]);
    run(&[
        "ip",
        "link",
        "set",
        "veth-srv-p",
        "netns",
        server_pid.as_str(),
    ]);
    for args in [
        vec!["ip", "addr", "add", "192.0.2.1/24", "dev", "veth-pcli"],
        vec!["ip", "addr", "add", "203.0.113.1/24", "dev", "veth-psrv"],
        vec!["ip", "link", "set", "veth-pcli", "up"],
        vec!["ip", "link", "set", "veth-psrv", "up"],
    ] {
        run(&args);
    }
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").expect("enable IPv4 forwarding");
    for args in [
        vec!["ip", "link", "set", "lo", "up"],
        vec!["ip", "addr", "add", "192.0.2.10/24", "dev", "veth-cli-p"],
        vec!["ip", "link", "set", "veth-cli-p", "up"],
        vec!["ip", "route", "add", "default", "via", "192.0.2.1"],
    ] {
        run_in_namespace(client_ns.pid(), &args);
    }
    for args in [
        vec!["ip", "link", "set", "lo", "up"],
        vec!["ip", "addr", "add", "203.0.113.20/24", "dev", "veth-srv-p"],
        vec!["ip", "link", "set", "veth-srv-p", "up"],
        vec!["ip", "route", "add", "default", "via", "203.0.113.1"],
    ] {
        run_in_namespace(server_ns.pid(), &args);
    }
    let _echo = ChildProcess::spawn(
        "nsenter",
        &[
            "-t",
            server_pid.as_str(),
            "-n",
            "socat",
            "TCP-LISTEN:443,bind=203.0.113.20,fork,reuseaddr",
            "ECHO",
        ],
    );
    std::thread::sleep(Duration::from_millis(300));
    let link =
        run_capture_in_namespace(client_ns.pid(), &["ip", "-o", "link", "show", "veth-cli-p"]);
    let client_mac = link
        .split_whitespace()
        .skip_while(|field| *field != "link/ether")
        .nth(1)
        .expect("client veth link/ether address")
        .to_string();

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let mut config = snm_core::TlsInspectionConfig {
        enabled: true,
        proxy_port: 0,
        transparent_enabled: true,
        scope: vec![snm_core::TlsInspectionScopeEntry {
            id: "docs".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    };

    // Correct interface+MAC pins: the forwarded flow is redirected.
    config.forwarded_devices = vec![format!("192.0.2.10 | if=veth-pcli | mac={client_mac}")];
    let IpcResult::TlsInspectionStatus(status) = set_config(namespace, &config) else {
        panic!("unexpected TLS status response")
    };
    assert!(status.forwarded_active, "{}", status.last_error);
    assert_eq!(echo_round_trip(client_ns.pid()), "ping");
    let deadline = Instant::now() + Duration::from_secs(3);
    while passed_through(namespace) < 1 {
        assert!(
            Instant::now() < deadline,
            "pinned forwarded flow was not redirected through the proxy"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let script = std::fs::read_to_string(daemon.state_dir.join("tls-redirect.nft"))
        .expect("read pinned redirect script");
    assert!(
        script.contains("iifname \"veth-pcli\"")
            && script.contains(&format!("ether saddr {client_mac}")),
        "redirect script lacks identity pins: {script}"
    );

    // Same source address on a wrong (but existing) interface is not
    // redirected and the direct path stays functional.
    config.forwarded_devices = vec![format!("192.0.2.10 | if=veth-psrv | mac={client_mac}")];
    let IpcResult::TlsInspectionStatus(status) = set_config(namespace, &config) else {
        panic!("unexpected TLS status response")
    };
    assert!(status.forwarded_active, "{}", status.last_error);
    assert_eq!(echo_round_trip(client_ns.pid()), "ping");
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(
        passed_through(namespace),
        1,
        "same source on the wrong interface was redirected"
    );

    // A mismatched MAC pin is not redirected either; the status advisory
    // reports that the live ARP table disagrees with the pin.
    config.forwarded_devices = vec!["192.0.2.10 | mac=02:00:00:00:00:99".into()];
    let IpcResult::TlsInspectionStatus(status) = set_config(namespace, &config) else {
        panic!("unexpected TLS status response")
    };
    assert!(status.forwarded_active, "{}", status.last_error);
    assert_eq!(echo_round_trip(client_ns.pid()), "ping");
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(
        passed_through(namespace),
        1,
        "source with a nonmatching MAC pin was redirected"
    );
    let result = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
        .expect("read pinned TLS status");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert!(
        status
            .last_error
            .contains("ARP neighbor table currently maps it to"),
        "expected ARP-mismatch advisory: {}",
        status.last_error
    );

    // A pinned interface that does not exist matches nothing and produces an
    // explicit advisory instead of silently inspecting everything.
    config.forwarded_devices = vec!["192.0.2.10 | if=nosuch0".into()];
    let IpcResult::TlsInspectionStatus(status) = set_config(namespace, &config) else {
        panic!("unexpected TLS status response")
    };
    assert!(status.forwarded_active, "{}", status.last_error);
    assert_eq!(echo_round_trip(client_ns.pid()), "ping");
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(
        passed_through(namespace),
        1,
        "source on a nonexistent pinned interface was redirected"
    );
    let result = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
        .expect("read missing-interface TLS status");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert!(
        status.last_error.contains("does not currently exist"),
        "expected missing-interface advisory: {}",
        status.last_error
    );

    // Unpinned entries keep working and are reported as address-only scope.
    config.forwarded_devices = vec!["192.0.2.10".into()];
    let IpcResult::TlsInspectionStatus(status) = set_config(namespace, &config) else {
        panic!("unexpected TLS status response")
    };
    assert!(status.forwarded_active, "{}", status.last_error);
    assert!(
        status.last_error.contains("spoofable network-layer scope"),
        "expected unpinned-source advisory: {}",
        status.last_error
    );
    assert_eq!(echo_round_trip(client_ns.pid()), "ping");
    let deadline = Instant::now() + Duration::from_secs(3);
    while passed_through(namespace) < 2 {
        assert!(
            Instant::now() < deadline,
            "unpinned forwarded flow was not redirected"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // Invalid pins are rejected over IPC instead of silently ignored.
    config.forwarded_devices = vec!["192.0.2.10 | if=bad name".into()];
    assert!(
        matches!(set_config(namespace, &config), IpcResult::Error { .. }),
        "an invalid interface pin must be rejected"
    );
    config.forwarded_devices = vec!["192.0.2.10 | mac=01:00:00:00:00:10".into()];
    assert!(
        matches!(set_config(namespace, &config), IpcResult::Error { .. }),
        "a multicast MAC pin must be rejected"
    );

    config.forwarded_devices = vec!["192.0.2.10".into()];
    config.enabled = false;
    let result =
        snm_ipc::request_with_namespace(namespace, IpcCommand::SetTlsInspectionConfig { config })
            .expect("disable pinned forwarded TLS config");
    assert!(matches!(result, IpcResult::TlsInspectionStatus(_)));
}

#[cfg(target_os = "linux")]
#[test]
fn netns_prompt_rule_holds_and_releases_outbound_tcp_packet() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    for args in [
        vec!["link", "add", "dummy0", "type", "dummy"],
        vec!["addr", "add", "192.0.2.1/24", "dev", "dummy0"],
        vec!["link", "set", "dummy0", "up"],
    ] {
        let output = Command::new("ip")
            .args(&args)
            .output()
            .expect("run ip in test namespace");
        assert!(
            output.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let prompt_rule = snm_core::FirewallRule {
        id: "ask-outbound".into(),
        enabled: true,
        action: snm_core::RuleAction::Prompt,
        direction: snm_core::RuleDirection::Outbound,
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceFirewallRules {
            rules: vec![prompt_rule],
        },
    )
    .expect("replace prompt rule response");
    assert!(
        matches!(response, IpcResult::FirewallStatus(_)),
        "{response:?}"
    );
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: true },
    )
    .expect("enable firewall response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("firewall enable failed or was invalid: {response:?}");
    };
    assert!(status.active, "firewall did not become active: {status:?}");

    std::thread::spawn(|| {
        let _ = std::net::TcpStream::connect((std::net::Ipv4Addr::new(192, 0, 2, 2), 80));
    });
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut prompt = None;
    while Instant::now() < deadline {
        if let Ok(IpcResult::FirewallPrompts { prompts }) =
            snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallPrompts)
            && let Some(first) = prompts.into_iter().next()
        {
            prompt = Some(first);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let prompt = prompt.expect("outbound SYN did not produce a firewall prompt");
    assert_eq!(prompt.destination, "192.0.2.2");
    assert_eq!(prompt.destination_port, Some(80));
    assert_eq!(prompt.protocol, "tcp");

    let decision = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::DecideFirewallPrompt {
            id: prompt.id,
            decision: snm_core::FirewallPromptDecision::once(true),
        },
    )
    .expect("prompt decision response");
    assert!(matches!(decision, IpcResult::Ack), "{decision:?}");

    let cleanup = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: false },
    )
    .expect("disable firewall response");
    assert!(
        matches!(cleanup, IpcResult::FirewallStatus(_)),
        "{cleanup:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn netns_per_application_reject_fails_outbound_tcp_connect_fast() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    for args in [
        vec!["link", "add", "dummyrej0", "type", "dummy"],
        vec!["addr", "add", "192.0.2.1/24", "dev", "dummyrej0"],
        vec!["link", "set", "dummyrej0", "up"],
    ] {
        let output = Command::new("ip")
            .args(&args)
            .output()
            .expect("run ip in test namespace");
        assert!(
            output.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let executable = std::env::current_exe()
        .expect("current test binary path")
        .to_string_lossy()
        .into_owned();
    let reject_rule = snm_core::FirewallRule {
        id: "reject-self".into(),
        enabled: true,
        action: snm_core::RuleAction::Reject,
        direction: snm_core::RuleDirection::Outbound,
        program: Some(executable),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceFirewallRules {
            rules: vec![reject_rule],
        },
    )
    .expect("replace reject rule response");
    assert!(
        matches!(response, IpcResult::FirewallStatus(_)),
        "{response:?}"
    );
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: true },
    )
    .expect("enable firewall response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("firewall enable failed or was invalid: {response:?}");
    };
    assert!(status.active, "firewall did not become active: {status:?}");

    // Reject must refuse the connecting socket promptly: a silent Block-style
    // drop would let connect() retransmit into its full timeout instead.
    let started = Instant::now();
    let result = std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::new(192, 0, 2, 2),
            80,
        )),
        Duration::from_secs(20),
    );
    let elapsed = started.elapsed();
    assert!(result.is_err(), "the rejected connect must fail");
    assert!(
        elapsed < Duration::from_secs(10),
        "per-application Reject must refuse the socket promptly instead of dropping into a retransmit timeout (elapsed {elapsed:?})"
    );

    let cleanup = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: false },
    )
    .expect("disable firewall response");
    assert!(
        matches!(cleanup, IpcResult::FirewallStatus(_)),
        "{cleanup:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn netns_numeric_threat_indicators_enforce_outbound_drops() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    for args in [
        vec!["link", "add", "dummyth0", "type", "dummy"],
        vec!["addr", "add", "192.0.2.1/24", "dev", "dummyth0"],
        vec!["addr", "add", "192.0.3.1/24", "dev", "dummyth0"],
        vec!["addr", "add", "2001:db8::1/64", "dev", "dummyth0"],
        vec!["link", "set", "dummyth0", "up"],
    ] {
        let output = Command::new("ip")
            .args(&args)
            .output()
            .expect("run ip in threat test namespace");
        assert!(
            output.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let invalid = snm_core::ThreatFirewallConfig {
        enabled: true,
        revision: 1,
        ipports: vec!["2001:db8::2:443".into()],
        ..Default::default()
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallThreatIntel { config: invalid },
    )
    .expect("invalid threat config response");
    assert!(
        matches!(response, IpcResult::Error { .. }),
        "invalid threat config was accepted: {response:?}"
    );

    let config = snm_core::ThreatFirewallConfig {
        enabled: true,
        revision: 2,
        ips: vec!["192.0.2.2".into(), "2001:db8::2".into()],
        // Deliberately overlap the exact IPv4 entry. nftables interval sets
        // reject overlapping raw elements, so the renderer must aggregate
        // them into equivalent non-overlapping networks.
        cidrs: vec!["192.0.2.0/24".into()],
        ipports: vec!["192.0.3.3:81".into()],
        domains: vec!["evil.test".into()],
        domain_indicators: 1,
        forward_exceptions: Vec::new(),
    };
    let response =
        snm_ipc::request_with_namespace(namespace, IpcCommand::SetFirewallThreatIntel { config })
            .expect("threat config response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("unexpected threat config response: {response:?}");
    };
    assert!(status.threat_firewall_enabled);
    assert!(!status.threat_firewall_active);
    assert_eq!(status.threat_firewall_indicators, 4);
    assert_eq!(status.threat_firewall_domain_indicators, 1);

    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: true },
    )
    .expect("enable firewall response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("firewall enable failed or was invalid: {response:?}");
    };
    assert!(status.active, "firewall did not become active: {status:?}");
    assert!(status.threat_firewall_active, "threat status: {status:?}");

    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::TestDomain {
            domain: "sub.evil.test".into(),
        },
    )
    .expect("threat domain test response");
    let IpcResult::DomainTest(result) = response else {
        panic!("unexpected threat domain test response: {response:?}");
    };
    assert_eq!(result.decision, "blocked");
    assert_eq!(result.origin.as_deref(), Some("ThreatIntel"));
    assert_eq!(result.matched_pattern.as_deref(), Some("evil.test"));

    // Feed synchronization is derived policy and must not restart the manual
    // safe-apply countdown on every revision, even when the active firewall is
    // otherwise restrictive. First create and confirm such a restrictive mode,
    // then reapply the threat snapshot and verify that no new pending rollback
    // appears.
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallMode {
            mode: "silent_deny".into(),
        },
    )
    .expect("set restrictive firewall mode");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("unexpected firewall mode response: {response:?}");
    };
    assert!(status.pending_confirmation);
    let response = snm_ipc::request_with_namespace(namespace, IpcCommand::ConfirmFirewallApply)
        .expect("confirm restrictive firewall mode");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("unexpected firewall confirm response: {response:?}");
    };
    assert!(!status.pending_confirmation);
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallThreatIntel {
            config: snm_core::ThreatFirewallConfig {
                enabled: true,
                revision: 3,
                ips: vec!["192.0.2.2".into(), "2001:db8::2".into()],
                cidrs: vec!["192.0.2.0/24".into()],
                ipports: vec!["192.0.3.3:81".into()],
                domains: vec!["evil.test".into()],
                domain_indicators: 1,
                forward_exceptions: Vec::new(),
            },
        },
    )
    .expect("threat config reapply response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("unexpected threat reapply response: {response:?}");
    };
    assert!(
        !status.pending_confirmation,
        "derived threat synchronization created a manual rollback countdown: {status:?}"
    );

    for endpoint in [
        "192.0.2.2:80".parse::<std::net::SocketAddr>().unwrap(),
        "192.0.3.3:81".parse::<std::net::SocketAddr>().unwrap(),
        "[2001:db8::2]:80".parse::<std::net::SocketAddr>().unwrap(),
    ] {
        std::thread::spawn(move || {
            let _ = std::net::TcpStream::connect_timeout(&endpoint, Duration::from_millis(300));
        });
    }

    // Per-indicator hits drain through FirewallDaemonStatus polls as deltas
    // keyed by canonical indicator value; the daemon never serializes the
    // kernel threat sets to attribute them.
    let mut indicator_hits = std::collections::HashMap::<(String, String), u64>::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(IpcResult::FirewallStatus(status)) =
            snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallStatus)
        {
            for hit in status.threat_indicator_hits {
                *indicator_hits.entry((hit.kind, hit.value)).or_insert(0) += hit.count;
            }
        }
        if indicator_hits.get(&("ip".into(), "192.0.2.2".into())) > Some(&0)
            && indicator_hits.get(&("ipport".into(), "192.0.3.3:81".into())) > Some(&0)
            && indicator_hits.get(&("ip".into(), "2001:db8::2".into())) > Some(&0)
            && indicator_hits.get(&("cidr".into(), "192.0.2.0/24".into())) > Some(&0)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    for (kind, value, label) in [
        ("ip", "192.0.2.2", "exact IPv4"),
        ("ipport", "192.0.3.3:81", "IP:port"),
        ("ip", "2001:db8::2", "exact IPv6"),
        ("cidr", "192.0.2.0/24", "covering CIDR"),
    ] {
        assert!(
            indicator_hits
                .get(&(kind.into(), value.into()))
                .copied()
                .unwrap_or(0)
                > 0,
            "{label} threat indicator did not record a kernel hit: {indicator_hits:?}"
        );
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut observed = String::new();
    while Instant::now() < deadline {
        let output = Command::new("nft")
            .args(["list", "table", "inet", "spacenetmon"])
            .output()
            .expect("list threat test nftables table");
        observed = String::from_utf8_lossy(&output.stdout).to_string();
        let threat_addr_hit = observed.lines().any(|line| {
            line.contains("ip daddr @snm_threat_ipv4")
                && line
                    .split("packets ")
                    .nth(1)
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|count| count.parse::<u64>().ok())
                    .unwrap_or(0)
                    > 0
        });
        let threat_port_hit = observed.lines().any(|line| {
            line.contains("tcp dport @snm_threat_ipv4_port")
                && line
                    .split("packets ")
                    .nth(1)
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|count| count.parse::<u64>().ok())
                    .unwrap_or(0)
                    > 0
        });
        let threat_ipv6_hit = observed.lines().any(|line| {
            line.contains("ip6 daddr @snm_threat_ipv6")
                && line
                    .split("packets ")
                    .nth(1)
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|count| count.parse::<u64>().ok())
                    .unwrap_or(0)
                    > 0
        });
        if threat_addr_hit && threat_port_hit && threat_ipv6_hit {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        observed
            .lines()
            .any(|line| line.contains("ip daddr @snm_threat_ipv4")
                && line.contains("packets")
                && !line.contains("packets 0")),
        "IPv4 threat set did not count a dropped packet:\n{observed}"
    );
    assert!(
        observed
            .lines()
            .any(|line| line.contains("tcp dport @snm_threat_ipv4_port")
                && line.contains("packets")
                && !line.contains("packets 0")),
        "IP/port threat set did not count a dropped packet:\n{observed}"
    );
    assert!(
        observed
            .lines()
            .any(|line| line.contains("ip6 daddr @snm_threat_ipv6")
                && line.contains("packets")
                && !line.contains("packets 0")),
        "IPv6 threat set did not count a dropped packet:\n{observed}"
    );

    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallThreatIntel {
            config: snm_core::ThreatFirewallConfig::default(),
        },
    )
    .expect("clear threat config response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("unexpected threat clear response: {response:?}");
    };
    assert!(!status.threat_firewall_enabled);
    assert_eq!(status.threat_firewall_indicators, 0);
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::TestDomain {
            domain: "sub.evil.test".into(),
        },
    )
    .expect("cleared threat domain test response");
    let IpcResult::DomainTest(result) = response else {
        panic!("unexpected cleared threat domain test response: {response:?}");
    };
    assert_eq!(result.decision, "forwarded");
    let output = Command::new("nft")
        .args(["list", "table", "inet", "spacenetmon"])
        .output()
        .expect("list cleared threat nftables table");
    let observed = String::from_utf8_lossy(&output.stdout);
    assert!(
        !observed.contains("snm_threat_ipv4"),
        "cleared threat sets remain in kernel table:\n{observed}"
    );

    let cleanup = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: false },
    )
    .expect("disable firewall response");
    assert!(
        matches!(cleanup, IpcResult::FirewallStatus(_)),
        "{cleanup:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn netns_numeric_threat_indicators_enforce_forwarded_drops() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    fn run(args: &[&str]) {
        let output = Command::new(args[0])
            .args(&args[1..])
            .output()
            .unwrap_or_else(|e| panic!("run {}: {e}", args.join(" ")));
        assert!(
            output.status.success(),
            "{} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fn run_ns(pid: u32, args: &[&str]) {
        let pid = pid.to_string();
        let mut full = vec!["-t", pid.as_str(), "-n"];
        full.extend_from_slice(args);
        let output = Command::new("nsenter")
            .args(&full)
            .output()
            .unwrap_or_else(|e| panic!("run nsenter {}: {e}", full.join(" ")));
        assert!(
            output.status.success(),
            "nsenter {} failed: {}",
            full.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fn wait_for_netns(pid: u32) {
        let child_ns = format!("/proc/{pid}/ns/net");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let (Ok(child), Ok(parent)) = (
                std::fs::read_link(&child_ns),
                std::fs::read_link("/proc/self/ns/net"),
            ) && child != parent
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("network namespace for pid {pid} did not become ready");
    }
    fn echo_round_trip(pid: u32, destination: &str) -> String {
        let pid = pid.to_string();
        let command =
            format!("printf ping | timeout 2 nc -w 1 {destination} 443 2>/dev/null || true");
        let output = Command::new("nsenter")
            .args(["-t", pid.as_str(), "-n", "sh", "-c", command.as_str()])
            .output()
            .expect("run forwarded client");
        String::from_utf8_lossy(&output.stdout).to_string()
    }

    run(&["ip", "link", "set", "lo", "up"]);
    let client_ns = ChildProcess::spawn("unshare", &["-n", "sleep", "60"]);
    let server_ns = ChildProcess::spawn("unshare", &["-n", "sleep", "60"]);
    wait_for_netns(client_ns.pid());
    wait_for_netns(server_ns.pid());
    let client_pid = client_ns.pid().to_string();
    let server_pid = server_ns.pid().to_string();
    run(&[
        "ip", "link", "add", "vthrfcli", "type", "veth", "peer", "name", "vthfcli",
    ]);
    run(&[
        "ip", "link", "add", "vthrfsrv", "type", "veth", "peer", "name", "vthfsrv",
    ]);
    run(&["ip", "link", "set", "vthfcli", "netns", client_pid.as_str()]);
    run(&["ip", "link", "set", "vthfsrv", "netns", server_pid.as_str()]);
    for args in [
        vec!["ip", "addr", "add", "192.0.2.1/24", "dev", "vthrfcli"],
        vec!["ip", "addr", "add", "203.0.113.1/24", "dev", "vthrfsrv"],
        vec!["ip", "link", "set", "vthrfcli", "up"],
        vec!["ip", "link", "set", "vthrfsrv", "up"],
    ] {
        run(&args);
    }
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").expect("enable IPv4 forwarding");
    for args in [
        vec!["ip", "link", "set", "lo", "up"],
        vec!["ip", "addr", "add", "192.0.2.10/24", "dev", "vthfcli"],
        vec!["ip", "link", "set", "vthfcli", "up"],
        vec!["ip", "route", "add", "default", "via", "192.0.2.1"],
    ] {
        run_ns(client_ns.pid(), &args);
    }
    for args in [
        vec!["ip", "link", "set", "lo", "up"],
        vec!["ip", "addr", "add", "203.0.113.20/24", "dev", "vthfsrv"],
        vec!["ip", "addr", "add", "203.0.113.21/24", "dev", "vthfsrv"],
        vec!["ip", "link", "set", "vthfsrv", "up"],
        vec!["ip", "route", "add", "default", "via", "203.0.113.1"],
    ] {
        run_ns(server_ns.pid(), &args);
    }
    let _echo = ChildProcess::spawn(
        "nsenter",
        &[
            "-t",
            server_pid.as_str(),
            "-n",
            "socat",
            "TCP-LISTEN:443,fork,reuseaddr",
            "ECHO",
        ],
    );
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(
        echo_round_trip(client_ns.pid(), "203.0.113.21"),
        "ping",
        "routed control destination did not pass before threat enforcement"
    );

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallThreatIntel {
            config: snm_core::ThreatFirewallConfig {
                enabled: true,
                revision: 1,
                ips: vec!["203.0.113.20".into()],
                ..Default::default()
            },
        },
    )
    .expect("set forwarded threat config");
    assert!(
        matches!(response, IpcResult::FirewallStatus(_)),
        "{response:?}"
    );
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: true },
    )
    .expect("enable firewall for forwarded threat test");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("firewall enable failed or was invalid: {response:?}");
    };
    assert!(status.active, "firewall did not become active: {status:?}");
    assert!(status.threat_firewall_active);

    assert_eq!(
        echo_round_trip(client_ns.pid(), "203.0.113.20"),
        "",
        "forwarded packet to threat destination was not dropped"
    );
    assert_eq!(
        echo_round_trip(client_ns.pid(), "203.0.113.21"),
        "ping",
        "non-threat forwarded destination was dropped"
    );
    let output = Command::new("nft")
        .args(["list", "table", "inet", "spacenetmon"])
        .output()
        .expect("list forwarded threat nftables table");
    let observed = String::from_utf8_lossy(&output.stdout).to_string();
    let forward_start = observed.find("chain forward").expect("forward chain");
    let forward = &observed[forward_start..];
    assert!(
        forward.contains("ip daddr @snm_threat_ipv4"),
        "forward chain lacks threat drop:\n{observed}"
    );
    assert!(
        !forward.lines().any(|line| line == "    counter drop"),
        "forwarding policy terminal drop became active while forwarding config was disabled:\n{observed}"
    );

    let cleanup = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: false },
    )
    .expect("disable firewall after forwarded threat test");
    assert!(
        matches!(cleanup, IpcResult::FirewallStatus(_)),
        "{cleanup:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn netns_routed_threat_forward_exceptions_bypass_only_configured_sources() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    fn run(args: &[&str]) {
        let output = Command::new(args[0])
            .args(&args[1..])
            .output()
            .unwrap_or_else(|e| panic!("run {}: {e}", args.join(" ")));
        assert!(
            output.status.success(),
            "{} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fn run_ns(pid: u32, args: &[&str]) -> String {
        let pid = pid.to_string();
        let mut full = vec!["-t", pid.as_str(), "-n"];
        full.extend_from_slice(args);
        let output = Command::new("nsenter")
            .args(&full)
            .output()
            .unwrap_or_else(|e| panic!("run nsenter {}: {e}", full.join(" ")));
        assert!(
            output.status.success(),
            "nsenter {} failed: {}",
            full.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).to_string()
    }
    fn wait_for_netns(pid: u32) {
        let child_ns = format!("/proc/{pid}/ns/net");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let (Ok(child), Ok(parent)) = (
                std::fs::read_link(&child_ns),
                std::fs::read_link("/proc/self/ns/net"),
            ) && child != parent
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("network namespace for pid {pid} did not become ready");
    }
    fn echo_round_trip(pid: u32, source: &str, destination: &str) -> String {
        let pid = pid.to_string();
        let command = format!(
            "printf ping | timeout 2 nc -w 1 -s {source} {destination} 443 2>/dev/null || true"
        );
        let output = Command::new("nsenter")
            .args(["-t", pid.as_str(), "-n", "sh", "-c", command.as_str()])
            .output()
            .expect("run forwarded client");
        String::from_utf8_lossy(&output.stdout).to_string()
    }

    run(&["ip", "link", "set", "lo", "up"]);
    let client_ns = ChildProcess::spawn("unshare", &["-n", "sleep", "90"]);
    let server_ns = ChildProcess::spawn("unshare", &["-n", "sleep", "90"]);
    wait_for_netns(client_ns.pid());
    wait_for_netns(server_ns.pid());
    let client_pid = client_ns.pid().to_string();
    let server_pid = server_ns.pid().to_string();
    run(&[
        "ip",
        "link",
        "add",
        "vthexrcli",
        "type",
        "veth",
        "peer",
        "name",
        "vthexcli",
    ]);
    run(&[
        "ip",
        "link",
        "add",
        "vthexrsrv",
        "type",
        "veth",
        "peer",
        "name",
        "vthexsrv",
    ]);
    run(&[
        "ip",
        "link",
        "set",
        "vthexcli",
        "netns",
        client_pid.as_str(),
    ]);
    run(&[
        "ip",
        "link",
        "set",
        "vthexsrv",
        "netns",
        server_pid.as_str(),
    ]);
    for args in [
        vec!["ip", "addr", "add", "192.0.4.1/24", "dev", "vthexrcli"],
        vec!["ip", "addr", "add", "203.0.114.1/24", "dev", "vthexrsrv"],
        vec!["ip", "link", "set", "vthexrcli", "up"],
        vec!["ip", "link", "set", "vthexrsrv", "up"],
    ] {
        run(&args);
    }
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").expect("enable IPv4 forwarding");
    for args in [
        vec!["ip", "link", "set", "lo", "up"],
        vec!["ip", "addr", "add", "192.0.4.10/24", "dev", "vthexcli"],
        vec!["ip", "addr", "add", "192.0.4.11/24", "dev", "vthexcli"],
        vec!["ip", "addr", "add", "192.0.4.12/24", "dev", "vthexcli"],
        vec!["ip", "addr", "add", "192.0.4.14/24", "dev", "vthexcli"],
        vec!["ip", "link", "set", "vthexcli", "up"],
        vec!["ip", "route", "add", "default", "via", "192.0.4.1"],
    ] {
        run_ns(client_ns.pid(), &args);
    }
    for args in [
        vec!["ip", "link", "set", "lo", "up"],
        vec!["ip", "addr", "add", "203.0.114.20/24", "dev", "vthexsrv"],
        vec!["ip", "addr", "add", "203.0.114.21/24", "dev", "vthexsrv"],
        vec!["ip", "link", "set", "vthexsrv", "up"],
        vec!["ip", "route", "add", "default", "via", "203.0.114.1"],
    ] {
        run_ns(server_ns.pid(), &args);
    }
    let client_mac = run_ns(
        client_ns.pid(),
        &["ip", "-o", "link", "show", "dev", "vthexcli"],
    )
    .split("link/ether ")
    .nth(1)
    .and_then(|rest| rest.split_whitespace().next())
    .expect("client veth MAC")
    .to_string();
    let _echo = ChildProcess::spawn(
        "nsenter",
        &[
            "-t",
            server_pid.as_str(),
            "-n",
            "socat",
            "TCP-LISTEN:443,fork,reuseaddr",
            "ECHO",
        ],
    );
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(
        echo_round_trip(client_ns.pid(), "192.0.4.11", "203.0.114.21"),
        "ping",
        "routed control destination did not pass before threat enforcement"
    );

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    // Non-base networks and unknown qualifiers must fail closed at the API.
    let invalid = snm_core::ThreatFirewallConfig {
        enabled: true,
        revision: 1,
        ips: vec!["203.0.114.20".into()],
        forward_exceptions: vec!["192.0.4.10/24".into()],
        ..Default::default()
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallThreatIntel { config: invalid },
    )
    .expect("invalid routed exception response");
    assert!(
        matches!(response, IpcResult::Error { .. }),
        "invalid routed threat exception was accepted: {response:?}"
    );

    let config = snm_core::ThreatFirewallConfig {
        enabled: true,
        revision: 2,
        ips: vec!["203.0.114.20".into()],
        // .10 is a plain source-address exception, .12 is pinned to the
        // router-side input interface and the client's on-link MAC, and .14
        // pins an interface that does not exist and must keep dropping.
        forward_exceptions: vec![
            "192.0.4.10".into(),
            format!("192.0.4.12 | if=vthexrcli | mac={client_mac}"),
            "192.0.4.14 | if=missing0".into(),
        ],
        ..Default::default()
    };
    let response =
        snm_ipc::request_with_namespace(namespace, IpcCommand::SetFirewallThreatIntel { config })
            .expect("routed exception threat config response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("unexpected routed exception config response: {response:?}");
    };
    assert_eq!(status.threat_firewall_forward_exceptions, 3);
    assert!(
        status
            .warnings
            .iter()
            .any(|warning| warning.contains("routed threat exception")),
        "routed threat exceptions should surface an explicit status warning: {:?}",
        status.warnings
    );
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: true },
    )
    .expect("enable firewall for routed exception test");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("firewall enable failed or was invalid: {response:?}");
    };
    assert!(status.active, "firewall did not become active: {status:?}");
    assert!(status.threat_firewall_active);

    // Configured sources bypass only the routed threat drop; every other
    // source to the same indicator is still dropped, and non-threat
    // destinations are unaffected.
    for (source, expected, note) in [
        (
            "192.0.4.10",
            "ping",
            "plain exception did not bypass the threat drop",
        ),
        (
            "192.0.4.11",
            "",
            "unconfigured source was not threat-dropped",
        ),
        (
            "192.0.4.12",
            "ping",
            "interface/MAC-pinned exception did not bypass the threat drop",
        ),
        (
            "192.0.4.14",
            "",
            "exception pinned to a missing interface still bypassed the drop",
        ),
    ] {
        assert_eq!(
            echo_round_trip(client_ns.pid(), source, "203.0.114.20"),
            expected,
            "{note}"
        );
        assert_eq!(
            echo_round_trip(client_ns.pid(), source, "203.0.114.21"),
            "ping",
            "non-threat forwarded destination from {source} was dropped"
        );
    }

    let output = Command::new("nft")
        .args(["list", "table", "inet", "spacenetmon"])
        .output()
        .expect("list routed exception nftables table");
    let observed = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(
        observed.contains("jump snm_threat_forward"),
        "forward chain lacks the threat sub-chain jump:\n{observed}"
    );
    for expected in [
        "ip saddr 192.0.4.10 counter",
        "ip saddr 192.0.4.12 counter",
        "iifname \"vthexrcli\"",
        "ether saddr",
        "iifname \"missing0\" ip saddr 192.0.4.14 counter",
        "queue to 107",
    ] {
        assert!(
            observed.contains(expected),
            "missing {expected:?}:\n{observed}"
        );
    }
    for source in ["192.0.4.10", "192.0.4.12", "192.0.4.14"] {
        assert!(
            observed.lines().any(|line| {
                line.contains(&format!("ip saddr {source}")) && line.trim_end().ends_with("return")
            }),
            "routed exception for {source} is not a return rule:\n{observed}"
        );
    }

    // Enabling a restrictive forwarding policy must still terminate excepted
    // sources: exceptions return before the threat drops only and never
    // bypass the configured forwarding policy tail.
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallForwardingConfig {
            config: snm_core::FirewallForwardingConfig {
                enabled: true,
                policy: snm_core::ForwardingPolicy::Drop,
                zones: Vec::new(),
                device_rules: Vec::new(),
            },
        },
    )
    .expect("enable restrictive forwarding policy");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("unexpected forwarding config response: {response:?}");
    };
    assert!(
        status.pending_confirmation,
        "restrictive forwarding change should start a safe-apply countdown: {status:?}"
    );
    let response = snm_ipc::request_with_namespace(namespace, IpcCommand::ConfirmFirewallApply)
        .expect("confirm forwarding policy apply");
    assert!(
        matches!(response, IpcResult::FirewallStatus(_)),
        "{response:?}"
    );
    for source in ["192.0.4.10", "192.0.4.12"] {
        assert_eq!(
            echo_round_trip(client_ns.pid(), source, "203.0.114.21"),
            "",
            "routed threat exception {source} bypassed the forwarding Drop policy"
        );
    }
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallForwardingConfig {
            config: snm_core::FirewallForwardingConfig::default(),
        },
    )
    .expect("restore default forwarding config");
    assert!(
        matches!(response, IpcResult::FirewallStatus(_)),
        "{response:?}"
    );
    assert_eq!(
        echo_round_trip(client_ns.pid(), "192.0.4.10", "203.0.114.20"),
        "ping",
        "plain exception did not bypass the threat drop after restoring the default policy"
    );

    let cleanup = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: false },
    )
    .expect("disable firewall after routed exception test");
    assert!(
        matches!(cleanup, IpcResult::FirewallStatus(_)),
        "{cleanup:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn netns_forwarded_device_rules_match_mac_and_follow_neighbour_ip_changes() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }

    fn run(args: &[&str]) {
        let output = Command::new(args[0])
            .args(&args[1..])
            .output()
            .unwrap_or_else(|e| panic!("run {}: {e}", args.join(" ")));
        assert!(
            output.status.success(),
            "{} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fn run_ns(pid: u32, args: &[&str]) -> String {
        let pid = pid.to_string();
        let mut full = vec!["-t", pid.as_str(), "-n"];
        full.extend_from_slice(args);
        let output = Command::new("nsenter")
            .args(&full)
            .output()
            .unwrap_or_else(|e| panic!("run nsenter {}: {e}", full.join(" ")));
        assert!(
            output.status.success(),
            "nsenter {} failed: {}",
            full.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).to_string()
    }
    fn run_ns_allow_failure(pid: u32, args: &[&str]) {
        let pid = pid.to_string();
        let mut full = vec!["-t", pid.as_str(), "-n"];
        full.extend_from_slice(args);
        let _ = Command::new("nsenter").args(&full).output();
    }
    fn wait_for_netns(pid: u32) {
        let child_ns = format!("/proc/{pid}/ns/net");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let (Ok(child), Ok(parent)) = (
                std::fs::read_link(&child_ns),
                std::fs::read_link("/proc/self/ns/net"),
            ) && child != parent
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("network namespace for pid {pid} did not become ready");
    }
    fn echo_round_trip(pid: u32, source: &str, destination: &str) -> String {
        let pid = pid.to_string();
        let family = if destination.contains(':') {
            "-6"
        } else {
            "-4"
        };
        let command = format!(
            "printf ping | timeout 3 nc {family} -w 2 -s {source} {destination} 443 2>/dev/null || true"
        );
        let output = Command::new("nsenter")
            .args(["-t", pid.as_str(), "-n", "sh", "-c", command.as_str()])
            .output()
            .expect("run forwarded echo client");
        String::from_utf8_lossy(&output.stdout).to_string()
    }
    fn confirm_pending(namespace: &str, status: &snm_core::FirewallDaemonStatus) {
        if status.pending_confirmation {
            let response =
                snm_ipc::request_with_namespace(namespace, IpcCommand::ConfirmFirewallApply)
                    .expect("confirm forwarded-device safe apply");
            assert!(
                matches!(response, IpcResult::FirewallStatus(_)),
                "{response:?}"
            );
        }
    }

    // Three namespaces: this test process is the router, `client_ns` carries
    // two independently MAC-addressed LAN interfaces representing two devices,
    // and `upstream_ns` is the remote side. Per-source policy routing keeps the
    // two emulated devices on their own router interfaces despite sharing the
    // client netns kernel.
    run(&["ip", "link", "set", "lo", "up"]);
    let client_ns = ChildProcess::spawn("unshare", &["-n", "sleep", "180"]);
    let upstream_ns = ChildProcess::spawn("unshare", &["-n", "sleep", "180"]);
    wait_for_netns(client_ns.pid());
    wait_for_netns(upstream_ns.pid());
    let client_pid = client_ns.pid().to_string();
    let upstream_pid = upstream_ns.pid().to_string();
    for args in [
        vec![
            "ip", "link", "add", "vfdra", "type", "veth", "peer", "name", "vfdca",
        ],
        vec![
            "ip", "link", "add", "vfdrb", "type", "veth", "peer", "name", "vfdcb",
        ],
        vec![
            "ip", "link", "add", "vfdrw", "type", "veth", "peer", "name", "vfdup",
        ],
    ] {
        run(&args);
    }
    for (interface, pid) in [
        ("vfdca", client_pid.as_str()),
        ("vfdcb", client_pid.as_str()),
        ("vfdup", upstream_pid.as_str()),
    ] {
        run(&["ip", "link", "set", interface, "netns", pid]);
    }
    for args in [
        vec!["ip", "addr", "add", "192.0.40.1/24", "dev", "vfdra"],
        vec!["ip", "addr", "add", "fd40::1/64", "dev", "vfdra", "nodad"],
        vec!["ip", "addr", "add", "192.0.41.1/24", "dev", "vfdrb"],
        vec!["ip", "addr", "add", "fd42::1/64", "dev", "vfdrb", "nodad"],
        vec!["ip", "addr", "add", "203.0.140.1/24", "dev", "vfdrw"],
        vec!["ip", "addr", "add", "fd43::1/64", "dev", "vfdrw", "nodad"],
        vec!["ip", "link", "set", "vfdra", "up"],
        vec!["ip", "link", "set", "vfdrb", "up"],
        vec!["ip", "link", "set", "vfdrw", "up"],
    ] {
        run(&args);
    }
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").expect("enable IPv4 forwarding");
    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").expect("enable IPv6 forwarding");
    for args in [
        vec!["ip", "link", "set", "lo", "up"],
        vec![
            "ip",
            "link",
            "set",
            "dev",
            "vfdca",
            "address",
            "3c:22:fb:40:40:10",
        ],
        vec![
            "ip",
            "link",
            "set",
            "dev",
            "vfdcb",
            "address",
            "3c:22:fb:40:40:11",
        ],
        vec!["ip", "addr", "add", "192.0.40.10/24", "dev", "vfdca"],
        vec!["ip", "addr", "add", "fd40::10/64", "dev", "vfdca", "nodad"],
        vec!["ip", "addr", "add", "192.0.41.11/24", "dev", "vfdcb"],
        vec!["ip", "addr", "add", "fd42::11/64", "dev", "vfdcb", "nodad"],
        vec!["ip", "link", "set", "vfdca", "up"],
        vec!["ip", "link", "set", "vfdcb", "up"],
        vec![
            "ip",
            "route",
            "add",
            "default",
            "via",
            "192.0.40.1",
            "dev",
            "vfdca",
        ],
        vec![
            "ip", "-6", "route", "add", "default", "via", "fd40::1", "dev", "vfdca",
        ],
        vec![
            "ip",
            "rule",
            "add",
            "from",
            "192.0.40.0/24",
            "table",
            "100",
            "priority",
            "100",
        ],
        vec![
            "ip",
            "route",
            "add",
            "default",
            "via",
            "192.0.40.1",
            "dev",
            "vfdca",
            "table",
            "100",
        ],
        vec![
            "ip",
            "rule",
            "add",
            "from",
            "192.0.41.0/24",
            "table",
            "101",
            "priority",
            "101",
        ],
        vec![
            "ip",
            "route",
            "add",
            "default",
            "via",
            "192.0.41.1",
            "dev",
            "vfdcb",
            "table",
            "101",
        ],
        vec![
            "ip",
            "-6",
            "rule",
            "add",
            "from",
            "fd40::/64",
            "table",
            "100",
            "priority",
            "100",
        ],
        vec![
            "ip", "-6", "route", "add", "default", "via", "fd40::1", "dev", "vfdca", "table", "100",
        ],
        vec![
            "ip",
            "-6",
            "rule",
            "add",
            "from",
            "fd42::/64",
            "table",
            "101",
            "priority",
            "101",
        ],
        vec![
            "ip", "-6", "route", "add", "default", "via", "fd42::1", "dev", "vfdcb", "table", "101",
        ],
    ] {
        run_ns(client_ns.pid(), &args);
    }
    for args in [
        vec!["ip", "link", "set", "lo", "up"],
        vec!["ip", "addr", "add", "203.0.140.20/24", "dev", "vfdup"],
        vec!["ip", "addr", "add", "fd43::20/64", "dev", "vfdup", "nodad"],
        vec!["ip", "link", "set", "vfdup", "up"],
        vec!["ip", "route", "add", "default", "via", "203.0.140.1"],
        vec!["ip", "-6", "route", "add", "default", "via", "fd43::1"],
    ] {
        run_ns(upstream_ns.pid(), &args);
    }

    let _upstream_echo4 = ChildProcess::spawn(
        "nsenter",
        &[
            "-t",
            upstream_pid.as_str(),
            "-n",
            "socat",
            "TCP4-LISTEN:443,fork,reuseaddr",
            "ECHO",
        ],
    );
    let _upstream_echo6 = ChildProcess::spawn(
        "nsenter",
        &[
            "-t",
            upstream_pid.as_str(),
            "-n",
            "socat",
            "TCP6-LISTEN:443,fork,reuseaddr,ipv6only=1",
            "ECHO",
        ],
    );
    let _client_echo4 = ChildProcess::spawn(
        "nsenter",
        &[
            "-t",
            client_pid.as_str(),
            "-n",
            "socat",
            "TCP4-LISTEN:443,fork,reuseaddr",
            "ECHO",
        ],
    );
    let _client_echo6 = ChildProcess::spawn(
        "nsenter",
        &[
            "-t",
            client_pid.as_str(),
            "-n",
            "socat",
            "TCP6-LISTEN:443,fork,reuseaddr,ipv6only=1",
            "ECHO",
        ],
    );
    std::thread::sleep(Duration::from_millis(350));
    for (source, destination) in [
        ("192.0.40.10", "203.0.140.20"),
        ("fd40::10", "fd43::20"),
        ("192.0.41.11", "203.0.140.20"),
        ("fd42::11", "fd43::20"),
    ] {
        assert_eq!(
            echo_round_trip(client_ns.pid(), source, destination),
            "ping",
            "baseline forwarded traffic {source} -> {destination} did not pass"
        );
    }
    for (source, destination) in [
        ("203.0.140.20", "192.0.40.10"),
        ("fd43::20", "fd40::10"),
        ("203.0.140.20", "192.0.41.11"),
        ("fd43::20", "fd42::11"),
    ] {
        assert_eq!(
            echo_round_trip(upstream_ns.pid(), source, destination),
            "ping",
            "baseline inbound forwarded traffic {source} -> {destination} did not pass"
        );
    }

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let forwarding = snm_core::FirewallForwardingConfig {
        enabled: true,
        policy: snm_core::ForwardingPolicy::Accept,
        zones: vec![
            snm_core::ForwardingZone {
                id: "lan-a".into(),
                name: "LAN A".into(),
                enabled: true,
                interfaces: vec!["vfdra".into()],
                note: String::new(),
            },
            snm_core::ForwardingZone {
                id: "lan-b".into(),
                name: "LAN B".into(),
                enabled: true,
                interfaces: vec!["vfdrb".into()],
                note: String::new(),
            },
            snm_core::ForwardingZone {
                id: "wan".into(),
                name: "WAN".into(),
                enabled: true,
                interfaces: vec!["vfdrw".into()],
                note: String::new(),
            },
        ],
        device_rules: Vec::new(),
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallForwardingConfig { config: forwarding },
    )
    .expect("forwarding config response");
    assert!(
        matches!(response, IpcResult::FirewallStatus(_)),
        "{response:?}"
    );

    let rule = snm_core::ForwardedDeviceRule {
        id: "netns-device-drop".into(),
        device_ref: "netns-device-a".into(),
        label: "Namespace device A".into(),
        device_mac: Some("3c:22:fb:40:40:10".into()),
        device_ips: vec!["192.0.40.10".into(), "fd40::10".into()],
        match_by: snm_core::ForwardedDeviceMatchBy::Mac,
        direction: snm_core::ForwardedDeviceRuleDirection::Both,
        action: snm_core::ForwardedDeviceRuleAction::Drop,
        destination: None,
        protocol: None,
        remote_ports: Vec::new(),
        interface: Some("vfdra".into()),
        zone_id: None,
        group: "Devices".into(),
        expiry: snm_core::ForwardedDeviceRuleExpiry::Never,
        enabled: true,
        created_by: "netns-integration-test".into(),
        created_unix_ms: 1,
        note: String::new(),
        hit_count: 0,
        last_hit_unix_ms: 0,
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceForwardedDeviceRules {
            rules: vec![rule.clone()],
        },
    )
    .expect("device-rule replacement response");
    assert!(
        matches!(response, IpcResult::FirewallStatus(_)),
        "{response:?}"
    );
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: true },
    )
    .expect("enable firewall for device-rule test");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("firewall enable failed or was invalid: {response:?}");
    };
    assert!(status.active, "firewall did not become active: {status:?}");
    confirm_pending(namespace, &status);
    std::thread::sleep(Duration::from_millis(300));

    // The MAC from-rule is family-independent, so TCP forwarded traffic from
    // the selected device is dropped for IPv4 and IPv6 while the second
    // device on a different MAC/interface remains unaffected.
    for (source, destination) in [("192.0.40.10", "203.0.140.20"), ("fd40::10", "fd43::20")] {
        assert_eq!(
            echo_round_trip(client_ns.pid(), source, destination),
            "",
            "MAC drop rule did not block {source} -> {destination}"
        );
    }
    for (source, destination) in [("192.0.41.11", "203.0.140.20"), ("fd42::11", "fd43::20")] {
        assert_eq!(
            echo_round_trip(client_ns.pid(), source, destination),
            "ping",
            "MAC drop rule affected second device {source}"
        );
    }

    // A MAC to-rule cannot match destination MAC in routed packets. It must
    // use the daemon-maintained neighbour-derived address sets instead. Use
    // new inbound connections: replies to device-originated connections are
    // intentionally accepted by the earlier established/related rule.
    let mut to_rule = rule.clone();
    to_rule.direction = snm_core::ForwardedDeviceRuleDirection::To;
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceForwardedDeviceRules {
            rules: vec![to_rule.clone()],
        },
    )
    .expect("to-direction replacement response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("unexpected to-direction replacement response: {response:?}");
    };
    confirm_pending(namespace, &status);
    for args in [
        vec![
            "ip",
            "neigh",
            "replace",
            "192.0.40.10",
            "lladdr",
            "3c:22:fb:40:40:10",
            "dev",
            "vfdra",
            "nud",
            "reachable",
        ],
        vec![
            "ip",
            "-6",
            "neigh",
            "replace",
            "fd40::10",
            "lladdr",
            "3c:22:fb:40:40:10",
            "dev",
            "vfdra",
            "nud",
            "reachable",
        ],
    ] {
        run(&args);
    }
    std::thread::sleep(Duration::from_millis(2600));
    assert_eq!(
        echo_round_trip(client_ns.pid(), "192.0.40.10", "203.0.140.20"),
        "ping",
        "removing the from direction still blocked device-originated IPv4 traffic"
    );
    for (source, destination) in [("203.0.140.20", "192.0.40.10"), ("fd43::20", "fd40::10")] {
        assert_eq!(
            echo_round_trip(upstream_ns.pid(), source, destination),
            "",
            "neighbour-backed MAC to-rule did not block {source} -> {destination}"
        );
    }
    for (source, destination) in [("203.0.140.20", "192.0.41.11"), ("fd43::20", "fd42::11")] {
        assert_eq!(
            echo_round_trip(upstream_ns.pid(), source, destination),
            "ping",
            "neighbour-backed MAC to-rule affected second device {destination}"
        );
    }

    // Move the device to new IPv4/IPv6 addresses with the same stable MAC.
    // No firewall replacement or ruleset reload is requested here; only the
    // daemon's neighbour-table scan may update the named nftables sets.
    for args in [
        vec!["ip", "addr", "add", "192.0.40.12/24", "dev", "vfdca"],
        vec!["ip", "addr", "add", "fd40::12/64", "dev", "vfdca", "nodad"],
    ] {
        run_ns(client_ns.pid(), &args);
    }
    for args in [
        vec![
            "ip",
            "neigh",
            "replace",
            "192.0.40.12",
            "lladdr",
            "3c:22:fb:40:40:10",
            "dev",
            "vfdra",
            "nud",
            "reachable",
        ],
        vec![
            "ip",
            "-6",
            "neigh",
            "replace",
            "fd40::12",
            "lladdr",
            "3c:22:fb:40:40:10",
            "dev",
            "vfdra",
            "nud",
            "reachable",
        ],
    ] {
        run(&args);
    }
    for args in [
        vec!["ip", "addr", "del", "192.0.40.10/24", "dev", "vfdca"],
        vec!["ip", "addr", "del", "fd40::10/64", "dev", "vfdca"],
    ] {
        run_ns_allow_failure(client_ns.pid(), &args);
    }
    for args in [
        vec!["ip", "neigh", "del", "192.0.40.10", "dev", "vfdra"],
        vec!["ip", "-6", "neigh", "del", "fd40::10", "dev", "vfdra"],
    ] {
        let output = Command::new(args[0])
            .args(&args[1..])
            .output()
            .expect("delete stale neighbour entry");
        let _ = output;
    }
    std::thread::sleep(Duration::from_millis(2700));
    let observed = ["snm_dev4_netns-device-drop", "snm_dev6_netns-device-drop"]
        .iter()
        .map(|set| {
            let output = Command::new("nft")
                .args(["list", "set", "inet", "spacenetmon", *set])
                .output()
                .expect("list device-rule nftables address set");
            assert!(
                output.status.success(),
                "nft list set {set} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    for expected in ["192.0.40.12", "fd40::12"] {
        assert!(
            observed.contains(expected),
            "neighbour scan did not add {expected} to the device address sets:\n{observed}"
        );
    }
    for stale in ["192.0.40.10", "fd40::10"] {
        assert!(
            !observed.contains(stale),
            "neighbour scan left stale address {stale} in the device address sets:\n{observed}"
        );
    }
    for destination in ["192.0.40.12", "fd40::12"] {
        let source = if destination.contains(':') {
            "fd43::20"
        } else {
            "203.0.140.20"
        };
        assert_eq!(
            echo_round_trip(upstream_ns.pid(), source, destination),
            "",
            "updated neighbour-backed MAC to-rule did not follow the device to {destination}"
        );
    }

    let cleanup = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: false },
    )
    .expect("disable firewall after device-rule test");
    assert!(
        matches!(cleanup, IpcResult::FirewallStatus(_)),
        "{cleanup:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn netns_static_block_rule_reports_exact_rule_attribution() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    for args in [
        vec!["link", "add", "dummy0", "type", "dummy"],
        vec!["addr", "add", "192.0.2.1/24", "dev", "dummy0"],
        vec!["link", "set", "dummy0", "up"],
    ] {
        let output = Command::new("ip")
            .args(&args)
            .output()
            .expect("run ip in test namespace");
        assert!(
            output.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let block_rule = snm_core::FirewallRule {
        id: "exact-kernel-block".into(),
        enabled: true,
        action: snm_core::RuleAction::Block,
        direction: snm_core::RuleDirection::Outbound,
        remote_host: Some("192.0.2.0/24".into()),
        remote_port: Some(80),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceFirewallRules {
            rules: vec![block_rule],
        },
    )
    .expect("replace exact block rule response");
    assert!(
        matches!(response, IpcResult::FirewallStatus(_)),
        "{response:?}"
    );
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: true },
    )
    .expect("enable firewall response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("firewall enable failed or was invalid: {response:?}");
    };
    assert!(status.active, "firewall did not become active: {status:?}");

    std::thread::spawn(|| {
        let _ = std::net::TcpStream::connect((std::net::Ipv4Addr::new(192, 0, 2, 2), 80));
    });
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut exact_event = None;
    while Instant::now() < deadline {
        if let Ok(IpcResult::FirewallStatus(status)) =
            snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallStatus)
            && let Some(event) = status.blocked.into_iter().find(|event| {
                event.destination == "192.0.2.2" && event.destination_port == Some(80)
            })
        {
            exact_event = Some(event);
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    let event = exact_event.expect("blocked SYN did not produce a kernel-blocked history row");
    assert_eq!(event.rule_id.as_deref(), Some("exact-kernel-block"));
    assert!(event.reason.contains("exact-kernel-block"));
    assert!(event.decision_source.contains("exact kernel nftables"));

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut hit_count = 0_u64;
    while Instant::now() < deadline {
        if let Ok(IpcResult::FirewallStatus(status)) =
            snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallStatus)
            && let Some(rule) = status
                .rules
                .iter()
                .find(|rule| rule.id == "exact-kernel-block")
            && rule.hit_count > 0
        {
            hit_count = rule.hit_count;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        hit_count > 0,
        "kernel counter did not reach the exact block rule"
    );

    let cleanup = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: false },
    )
    .expect("disable firewall response");
    assert!(
        matches!(cleanup, IpcResult::FirewallStatus(_)),
        "{cleanup:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn netns_once_block_rule_expires_after_first_kernel_hit() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    for args in [
        vec!["link", "add", "dummy0", "type", "dummy"],
        vec!["addr", "add", "192.0.2.1/24", "dev", "dummy0"],
        vec!["link", "set", "dummy0", "up"],
    ] {
        let output = Command::new("ip")
            .args(&args)
            .output()
            .expect("run ip in test namespace");
        assert!(
            output.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let block_rule = snm_core::FirewallRule {
        id: "once-kernel-block".into(),
        enabled: true,
        action: snm_core::RuleAction::Block,
        direction: snm_core::RuleDirection::Outbound,
        remote_host: Some("192.0.2.0/24".into()),
        remote_port: Some(80),
        protocol: Some("tcp".into()),
        lifetime: snm_core::RuleLifetime::Once,
        ..Default::default()
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceFirewallRules {
            rules: vec![block_rule],
        },
    )
    .expect("replace once block rule response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("once rule replacement failed or was invalid: {response:?}");
    };
    assert!(
        status
            .rules
            .iter()
            .any(|rule| rule.id == "once-kernel-block"),
        "once rule was not accepted initially: {status:?}"
    );
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: true },
    )
    .expect("enable firewall response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("firewall enable failed or was invalid: {response:?}");
    };
    assert!(status.active, "firewall did not become active: {status:?}");

    std::thread::spawn(|| {
        let _ = std::net::TcpStream::connect((std::net::Ipv4Addr::new(192, 0, 2, 2), 80));
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut removed = false;
    let mut exact_event = false;
    let mut last_summary = String::from("no status");
    while Instant::now() < deadline {
        if let Ok(IpcResult::FirewallStatus(status)) =
            snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallStatus)
        {
            removed = !status
                .rules
                .iter()
                .any(|rule| rule.id == "once-kernel-block");
            exact_event = status.blocked.iter().any(|event| {
                event.rule_id.as_deref() == Some("once-kernel-block")
                    && event.destination == "192.0.2.2"
                    && event.destination_port == Some(80)
            });
            last_summary = format!(
                "rules={:?} blocked={:?} error={:?}",
                status
                    .rules
                    .iter()
                    .map(|rule| (rule.id.clone(), rule.hit_count, rule.last_hit_unix_ms))
                    .collect::<Vec<_>>(),
                status
                    .blocked
                    .iter()
                    .map(|event| {
                        (
                            event.rule_id.clone(),
                            event.destination.clone(),
                            event.destination_port,
                            event.reason.clone(),
                        )
                    })
                    .collect::<Vec<_>>(),
                status.last_error
            );
            if removed && exact_event {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert!(
        exact_event,
        "once rule did not record its first exact kernel-blocked connection; {last_summary}"
    );
    assert!(
        removed,
        "once rule remained installed after its first verified hit"
    );

    let cleanup = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: false },
    )
    .expect("disable firewall response");
    assert!(
        matches!(cleanup, IpcResult::FirewallStatus(_)),
        "{cleanup:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn netns_until_app_exits_program_rule_expires_after_script_process_exit() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    let Ok(python) = std::fs::canonicalize("/usr/bin/python3") else {
        eprintln!("skipping: /usr/bin/python3 is unavailable");
        return;
    };
    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let script = daemon.state_dir.join("until-app-exits-script.py");
    std::fs::write(&script, "import time\ntime.sleep(2.5)\n").expect("write test script");
    let script = std::fs::canonicalize(&script).expect("canonicalize test script");
    let mut child = Command::new(&python)
        .arg(&script)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn pinned python script");
    let executable_hash = snm_core::hex_lower(sha2::Sha256::digest(
        std::fs::read(&python).expect("read python executable"),
    ));
    let script_hash = snm_core::hex_lower(sha2::Sha256::digest(
        std::fs::read(&script).expect("read python script"),
    ));
    let rule = snm_core::FirewallRule {
        id: "until-script-block".into(),
        enabled: true,
        action: snm_core::RuleAction::Block,
        direction: snm_core::RuleDirection::Outbound,
        program: Some(python.to_string_lossy().into_owned()),
        program_sha256: Some(executable_hash),
        program_script: Some(script.to_string_lossy().into_owned()),
        program_script_sha256: Some(script_hash),
        remote_host: Some("192.0.2.0/24".into()),
        protocol: Some("tcp".into()),
        lifetime: snm_core::RuleLifetime::UntilAppExits,
        ..Default::default()
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceFirewallRules { rules: vec![rule] },
    )
    .expect("replace until-app-exits rule response");
    assert!(
        matches!(response, IpcResult::FirewallStatus(_)),
        "{response:?}"
    );
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: true },
    )
    .expect("enable firewall response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("firewall enable failed or was invalid: {response:?}");
    };
    assert!(status.active, "firewall did not become active: {status:?}");

    std::thread::sleep(Duration::from_millis(1_200));
    assert!(
        child.try_wait().expect("check script child").is_none(),
        "pinned script exited before the running-process assertion"
    );
    if let Ok(IpcResult::FirewallStatus(status)) =
        snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallStatus)
    {
        assert!(
            status
                .rules
                .iter()
                .any(|rule| rule.id == "until-script-block"),
            "until-app-exits rule disappeared while the pinned script was still running"
        );
    }
    let child_deadline = Instant::now() + Duration::from_secs(4);
    while child.try_wait().expect("wait for script child").is_none() {
        assert!(
            Instant::now() < child_deadline,
            "pinned script did not exit naturally"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut removed = false;
    while Instant::now() < deadline {
        if let Ok(IpcResult::FirewallStatus(status)) =
            snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallStatus)
            && !status
                .rules
                .iter()
                .any(|rule| rule.id == "until-script-block")
        {
            removed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert!(
        removed,
        "until-app-exits rule remained installed after the pinned script process exited"
    );

    let cleanup = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: false },
    )
    .expect("disable firewall response");
    assert!(
        matches!(cleanup, IpcResult::FirewallStatus(_)),
        "{cleanup:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn netns_program_rule_blocks_matching_executable_and_changed_pin_prompts() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    for args in [
        vec!["link", "add", "dummy0", "type", "dummy"],
        vec!["addr", "add", "192.0.2.1/24", "dev", "dummy0"],
        vec!["link", "set", "dummy0", "up"],
    ] {
        let output = Command::new("ip")
            .args(&args)
            .output()
            .expect("run ip in test namespace");
        assert!(
            output.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let program = std::env::current_exe()
        .expect("current test executable")
        .to_string_lossy()
        .into_owned();
    let hash = {
        use sha2::{Digest, Sha256};
        snm_core::hex_lower(Sha256::digest(
            std::fs::read(&program).expect("read test executable"),
        ))
    };
    let mut program_rule = snm_core::FirewallRule {
        id: "program-block".into(),
        enabled: true,
        action: snm_core::RuleAction::Block,
        direction: snm_core::RuleDirection::Outbound,
        program: Some(program.clone()),
        program_sha256: Some(hash),
        remote_host: Some("192.0.2.0/24".into()),
        remote_port: Some(80),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceFirewallRules {
            rules: vec![program_rule.clone()],
        },
    )
    .expect("replace program rule response");
    assert!(
        matches!(response, IpcResult::FirewallStatus(_)),
        "{response:?}"
    );
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: true },
    )
    .expect("enable firewall response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("firewall enable failed or was invalid: {response:?}");
    };
    assert!(status.active, "firewall did not become active: {status:?}");

    std::thread::spawn(|| {
        let _ = std::net::TcpStream::connect((std::net::Ipv4Addr::new(192, 0, 2, 2), 80));
    });
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut program_event = None;
    while Instant::now() < deadline {
        if let Ok(IpcResult::FirewallStatus(status)) =
            snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallStatus)
            && let Some(event) = status.blocked.into_iter().find(|event| {
                event.destination == "192.0.2.2" && event.destination_port == Some(80)
            })
        {
            program_event = Some(event);
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    let event = program_event.expect("program rule did not produce a blocked history row");
    assert_eq!(event.rule_id.as_deref(), Some("program-block"));
    assert!(event.reason.contains("per-application firewall rule"));
    assert!(event.process_path.as_deref() == Some(program.as_str()));

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut hit_count = 0_u64;
    while Instant::now() < deadline {
        if let Ok(IpcResult::FirewallStatus(status)) =
            snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallStatus)
            && let Some(rule) = status.rules.iter().find(|rule| rule.id == "program-block")
            && rule.hit_count > 0
        {
            hit_count = rule.hit_count;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        hit_count > 0,
        "userspace program attribution did not increment the rule hit count"
    );

    program_rule.program_sha256 = Some("0".repeat(64));
    program_rule.remote_port = Some(81);
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::ReplaceFirewallRules {
            rules: vec![program_rule],
        },
    )
    .expect("replace changed-pin rule response");
    assert!(
        matches!(response, IpcResult::FirewallStatus(_)),
        "{response:?}"
    );
    std::thread::spawn(|| {
        let _ = std::net::TcpStream::connect((std::net::Ipv4Addr::new(192, 0, 2, 2), 81));
    });
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut changed_prompt = None;
    while Instant::now() < deadline {
        if let Ok(IpcResult::FirewallPrompts { prompts }) =
            snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallPrompts)
            && let Some(prompt) = prompts
                .into_iter()
                .find(|prompt| prompt.destination_port == Some(81))
        {
            changed_prompt = Some(prompt);
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    let prompt = changed_prompt.expect("changed executable pin did not produce a review prompt");
    assert!(prompt.detail.contains("Program changed"));

    let cleanup = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: false },
    )
    .expect("disable firewall response");
    assert!(
        matches!(cleanup, IpcResult::FirewallStatus(_)),
        "{cleanup:?}"
    );
}

/// Craft a minimal QUIC v1 Initial packet whose CRYPTO stream carries a
/// ClientHello with the given SNI, using the public RFC 9001 initial keys.
/// This is the same construction as the daemon's unit tests and exercises
/// the real userspace classifier end to end.
#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
fn craft_quic_initial(sni: &str) -> Vec<u8> {
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .expect("TLS 1.3 suite")
        .quic_suite()
        .expect("QUIC initial suite");
    let dcid = [0x5au8; 8];
    let scid = [0x33u8; 4];
    let keys = suite.keys(&dcid, rustls::Side::Client, rustls::quic::Version::V1);
    // ClientHello body.
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&[0, 2, 0x13, 0x01]);
    body.extend_from_slice(&[1, 0]);
    let host = sni.as_bytes();
    let mut extensions = Vec::new();
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&(host.len() as u16 + 3).to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(host);
    extensions.extend_from_slice(&0u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_ext);
    extensions.extend_from_slice(&43u16.to_be_bytes());
    extensions.extend_from_slice(&3u16.to_be_bytes());
    extensions.extend_from_slice(&[2, 0x03, 0x04]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let mut hello = vec![0x01u8];
    hello.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hello.extend_from_slice(&body);
    // Single CRYPTO frame covering the whole ClientHello.
    let mut frames = Vec::new();
    frames.push(0x06u8);
    write_quic_varint(&mut frames, 0);
    write_quic_varint(&mut frames, hello.len() as u64);
    frames.extend_from_slice(&hello);
    frames.push(0x01);
    // Header: long header, Initial, 4-byte packet number.
    let pn_len = 4usize;
    let mut header = vec![0xc0u8 | (pn_len as u8 - 1)];
    header.extend_from_slice(&1u32.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(&dcid);
    header.push(scid.len() as u8);
    header.extend_from_slice(&scid);
    write_quic_varint(&mut header, 0);
    write_quic_varint(&mut header, (pn_len + frames.len() + 16) as u64);
    let pn_offset = header.len();
    header.extend_from_slice(&0u32.to_be_bytes());
    let mut payload = frames;
    let tag = keys
        .local
        .packet
        .encrypt_in_place(0, &header, &mut payload)
        .expect("encrypt initial");
    payload.extend_from_slice(tag.as_ref());
    let mut packet = header;
    packet.extend_from_slice(&payload);
    let sample = packet[pn_offset + 4..pn_offset + 4 + 16].to_vec();
    let mut first_byte = packet[0];
    let mut pn_bytes = [0u8; 4];
    pn_bytes.copy_from_slice(&packet[pn_offset..pn_offset + 4]);
    keys.local
        .header
        .encrypt_in_place(&sample, &mut first_byte, &mut pn_bytes)
        .expect("protect header");
    packet[0] = first_byte;
    packet[pn_offset..pn_offset + 4].copy_from_slice(&pn_bytes);
    packet
}

#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
fn write_quic_varint(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=63 => out.push(value as u8),
        64..=16383 => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        16384..=1_073_741_823 => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
#[test]
fn netns_scoped_quic_classification_allows_out_of_scope_and_blocks_scoped_sni() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    let lo = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .output()
        .expect("ip link set lo up");
    assert!(
        lo.status.success(),
        "ip link set lo up failed: {}",
        String::from_utf8_lossy(&lo.stderr)
    );
    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();
    let mut config = snm_core::TlsInspectionConfig {
        enabled: true,
        proxy_port: 0,
        quic_mode: snm_core::TlsQuicMode::Block,
        scope: vec![snm_core::TlsInspectionScopeEntry {
            id: "docs".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let result = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetTlsInspectionConfig {
            config: config.clone(),
        },
    )
    .expect("set scoped QUIC config");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert!(status.proxy_running, "{}", status.last_error);
    let output = Command::new("nft")
        .args(["list", "table", "inet", "spacenetmon_tls"])
        .output()
        .expect("list TLS nft table");
    let table = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && table.contains("queue flags bypass to 104"),
        "expected scoped QUIC queue rules: {table} {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Non-QUIC UDP/443 traffic is not queued and passes the output chain.
    let listener = std::net::UdpSocket::bind("127.0.0.1:443").expect("bind UDP listener");
    listener
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set read timeout");
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP sender");
    sender
        .send_to(b"not-a-quic-packet", "127.0.0.1:443")
        .expect("send non-QUIC datagram");
    let mut buf = [0u8; 2048];
    let (len, _) = listener
        .recv_from(&mut buf)
        .expect("recv non-QUIC datagram");
    assert_eq!(&buf[..len], b"not-a-quic-packet");

    // An out-of-scope SNI keeps working: the Initial is verified, the flow
    // is accepted, and the held packet is released to the listener.
    let initial = craft_quic_initial("unscoped.example");
    let allowed = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind allowed sender");
    allowed
        .send_to(&initial, "127.0.0.1:443")
        .expect("send allowed Initial");
    let (len, _) = listener
        .recv_from(&mut buf)
        .expect("allowed Initial was not released");
    assert_eq!(&buf[..len], initial.as_slice());

    // An Inspect-scoped SNI is dropped so the client falls back to TCP.
    let blocked = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind blocked sender");
    blocked
        .send_to(&craft_quic_initial("example.com"), "127.0.0.1:443")
        .expect("send blocked Initial");
    assert!(
        listener.recv_from(&mut buf).is_err(),
        "scoped Initial should have been dropped"
    );

    // An undecryptable long-header packet drops fail-safe.
    let undecryptable = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind junk sender");
    let mut junk = craft_quic_initial("junk.example");
    let last = junk.len() - 1;
    junk[last] ^= 0x40;
    undecryptable
        .send_to(&junk, "127.0.0.1:443")
        .expect("send undecryptable Initial");
    assert!(
        listener.recv_from(&mut buf).is_err(),
        "undecryptable Initial should have been dropped"
    );

    std::thread::sleep(Duration::from_millis(300));
    let result = snm_ipc::request_with_namespace(namespace, IpcCommand::TlsInspectionStatus)
        .expect("TLS status");
    let IpcResult::TlsInspectionStatus(status) = result else {
        panic!("unexpected TLS status response: {result:?}")
    };
    assert!(
        status.quic_packets_queued >= 3,
        "queued counter: {}",
        status.quic_packets_queued
    );
    assert!(
        status.quic_flows_allowed >= 1,
        "allowed counter: {}",
        status.quic_flows_allowed
    );
    assert!(
        status.quic_flows_blocked >= 1,
        "blocked counter: {}",
        status.quic_flows_blocked
    );
    assert!(
        status.quic_packets_dropped >= 1,
        "dropped counter: {}",
        status.quic_packets_dropped
    );

    config.enabled = false;
    let result =
        snm_ipc::request_with_namespace(namespace, IpcCommand::SetTlsInspectionConfig { config })
            .expect("disable TLS config");
    assert!(matches!(result, IpcResult::TlsInspectionStatus(_)));
    let output = Command::new("nft")
        .args(["list", "table", "inet", "spacenetmon_tls"])
        .output()
        .expect("check TLS nft table cleanup");
    assert!(!output.status.success(), "TLS nft table was not removed");
}

#[cfg(target_os = "linux")]
#[test]
fn netns_dns_bypass_config_syncs_but_stays_gated_without_local_resolver() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "add", "dummydb0", "type", "dummy"],
        vec!["addr", "add", "192.0.2.1/24", "dev", "dummydb0"],
        vec!["link", "set", "dummydb0", "up"],
    ] {
        let output = Command::new("ip")
            .args(&args)
            .output()
            .expect("run ip in dns-bypass test namespace");
        assert!(
            output.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();

    // Invalid exceptions are rejected before any state changes.
    let invalid = snm_core::DnsBypassConfig {
        enabled: true,
        exceptions: vec!["0.0.0.0/0".into()],
        ..Default::default()
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallDnsBypass { config: invalid },
    )
    .expect("invalid dns-bypass response");
    assert!(
        matches!(response, IpcResult::Error { .. }),
        "invalid dns-bypass config was accepted: {response:?}"
    );

    // The stored opt-in syncs into daemon state, but without the daemon
    // resolver bound and system DNS verified on loopback, the safety gate
    // must keep the port-53/853 rejects out of the live ruleset.
    let config = snm_core::DnsBypassConfig {
        enabled: true,
        block_public_doh: true,
        exceptions: vec!["192.0.3.0/24".into()],
    };
    let response =
        snm_ipc::request_with_namespace(namespace, IpcCommand::SetFirewallDnsBypass { config })
            .expect("dns-bypass config response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("unexpected dns-bypass response: {response:?}");
    };
    assert!(status.dns_bypass_enabled, "status: {status:?}");
    assert!(
        !status.dns_bypass_active,
        "gate must stay closed without the local resolver: {status:?}"
    );
    assert_eq!(status.dns_bypass_exceptions, 1);

    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: true },
    )
    .expect("enable firewall response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("firewall enable failed or was invalid: {response:?}");
    };
    assert!(status.active, "firewall did not become active: {status:?}");
    assert!(
        !status.dns_bypass_active,
        "enabled-but-unverified bypass must not enforce: {status:?}"
    );
    assert!(
        status
            .warnings
            .iter()
            .any(|warning| warning.contains("DNS-bypass protection is enabled but not enforcing")),
        "the gated-off state must surface an explicit warning: {:?}",
        status.warnings
    );

    // With the gate closed the rendered table contains no port-53/853 rejects
    // and a client connect to a remote resolver is not refused.
    let table = Command::new("nft")
        .args(["list", "table", "inet", "spacenetmon"])
        .output()
        .expect("list firewall table");
    assert!(table.status.success(), "firewall table missing");
    let table_text = String::from_utf8_lossy(&table.stdout);
    assert!(
        !table_text.contains("dport { 53, 853 }"),
        "unenforced bypass must not render port rejects:\n{table_text}"
    );
    assert!(!table_text.contains("snm_doh_ipv4"));
    let started = Instant::now();
    let probe = std::net::TcpStream::connect_timeout(
        &"192.0.2.2:53".parse().unwrap(),
        Duration::from_millis(1500),
    );
    assert!(
        probe.is_err() && started.elapsed() >= Duration::from_secs(1),
        "unenforced bypass must not refuse DNS connects (probe: {probe:?}, elapsed {:?})",
        started.elapsed()
    );

    // Disable-all removes the owned table including any bypass residue.
    let report = snm_ipc::request_with_namespace(namespace, IpcCommand::DisableAll)
        .expect("disable-all response");
    let IpcResult::DisableReport(report) = report else {
        panic!("unexpected disable-all response: {report:?}");
    };
    assert!(report.firewall_removed, "report: {report:?}");
    let table = Command::new("nft")
        .args(["list", "table", "inet", "spacenetmon"])
        .output()
        .expect("check firewall table cleanup");
    assert!(
        !table.status.success(),
        "owned nft table must be removed by disable-all"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn netns_lan_dns_zones_and_forwarded_device_detection() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run inside `unshare -Urn` with SNM_TEST_NETNS=1");
        return;
    }
    fn run(args: &[&str]) {
        let output = Command::new(args[0])
            .args(&args[1..])
            .output()
            .unwrap_or_else(|e| panic!("run {}: {e}", args.join(" ")));
        assert!(
            output.status.success(),
            "{} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fn run_ns(pid: u32, args: &[&str]) -> String {
        let pid = pid.to_string();
        let mut full = vec!["-t", pid.as_str(), "-n"];
        full.extend_from_slice(args);
        let output = Command::new("nsenter")
            .args(&full)
            .output()
            .unwrap_or_else(|e| panic!("run nsenter {}: {e}", full.join(" ")));
        assert!(
            output.status.success(),
            "nsenter {} failed: {}",
            full.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).to_string()
    }
    fn wait_for_netns(pid: u32) {
        let child_ns = format!("/proc/{pid}/ns/net");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let (Ok(child), Ok(parent)) = (
                std::fs::read_link(&child_ns),
                std::fs::read_link("/proc/self/ns/net"),
            ) && child != parent
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("network namespace for pid {pid} did not become ready");
    }
    fn dig_ns(pid: u32, source: Option<&str>, server: &str, name: &str, tcp: bool) -> String {
        let pid = pid.to_string();
        let bind = source
            .map(|source| format!("-b {source} "))
            .unwrap_or_default();
        let tcp_flag = if tcp { "+tcp " } else { "" };
        let command =
            format!("dig {tcp_flag}+time=1 +tries=1 +noedns {bind}@{server} {name} A 2>&1 || true");
        let output = Command::new("nsenter")
            .args(["-t", pid.as_str(), "-n", "sh", "-c", command.as_str()])
            .output()
            .expect("run dig in client namespace");
        String::from_utf8_lossy(&output.stdout).to_string()
    }
    fn echo_round_trip(pid: u32, source: &str, destination: &str) -> String {
        let pid = pid.to_string();
        let command = format!(
            "printf ping | timeout 2 nc -w 1 -s {source} {destination} 443 2>/dev/null || true"
        );
        let output = Command::new("nsenter")
            .args(["-t", pid.as_str(), "-n", "sh", "-c", command.as_str()])
            .output()
            .expect("run forwarded client");
        String::from_utf8_lossy(&output.stdout).to_string()
    }
    fn firewall_status(namespace: &str) -> Box<snm_core::FirewallDaemonStatus> {
        let response = snm_ipc::request_with_namespace(namespace, IpcCommand::FirewallStatus)
            .expect("firewall status request");
        let IpcResult::FirewallStatus(status) = response else {
            panic!("unexpected firewall status response: {response:?}");
        };
        status
    }

    // Router topology: this test process is the router namespace, with one
    // veth pair to the client namespace and one to the upstream namespace.
    run(&["ip", "link", "set", "lo", "up"]);
    let client_ns = ChildProcess::spawn("unshare", &["-n", "sleep", "180"]);
    let upstream_ns = ChildProcess::spawn("unshare", &["-n", "sleep", "180"]);
    wait_for_netns(client_ns.pid());
    wait_for_netns(upstream_ns.pid());
    let client_pid = client_ns.pid().to_string();
    let upstream_pid = upstream_ns.pid().to_string();
    run(&[
        "ip", "link", "add", "vldrlan", "type", "veth", "peer", "name", "vldclan",
    ]);
    run(&[
        "ip", "link", "add", "vldrwan", "type", "veth", "peer", "name", "vldups",
    ]);
    run(&["ip", "link", "set", "vldclan", "netns", client_pid.as_str()]);
    run(&[
        "ip",
        "link",
        "set",
        "vldups",
        "netns",
        upstream_pid.as_str(),
    ]);
    for args in [
        vec!["ip", "addr", "add", "192.0.30.1/24", "dev", "vldrlan"],
        vec!["ip", "addr", "add", "fd30::1/64", "dev", "vldrlan"],
        vec!["ip", "addr", "add", "203.0.130.1/24", "dev", "vldrwan"],
        vec!["ip", "addr", "add", "fd31::1/64", "dev", "vldrwan"],
        vec!["ip", "link", "set", "vldrlan", "up"],
        vec!["ip", "link", "set", "vldrwan", "up"],
    ] {
        run(&args);
    }
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").expect("enable IPv4 forwarding");
    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").expect("enable IPv6 forwarding");
    for args in [
        vec!["ip", "link", "set", "lo", "up"],
        vec!["ip", "addr", "add", "192.0.30.10/24", "dev", "vldclan"],
        vec!["ip", "addr", "add", "192.0.30.11/24", "dev", "vldclan"],
        vec!["ip", "addr", "add", "fd30::10/64", "dev", "vldclan"],
        vec!["ip", "link", "set", "vldclan", "up"],
        vec!["ip", "route", "add", "default", "via", "192.0.30.1"],
        vec!["ip", "-6", "route", "add", "default", "via", "fd30::1"],
    ] {
        run_ns(client_ns.pid(), &args);
    }
    for args in [
        vec!["ip", "link", "set", "lo", "up"],
        vec!["ip", "addr", "add", "203.0.130.20/24", "dev", "vldups"],
        vec!["ip", "addr", "add", "fd31::20/64", "dev", "vldups"],
        vec!["ip", "link", "set", "vldups", "up"],
        vec!["ip", "route", "add", "default", "via", "203.0.130.1"],
        vec!["ip", "-6", "route", "add", "default", "via", "fd31::1"],
    ] {
        run_ns(upstream_ns.pid(), &args);
    }
    let _echo = ChildProcess::spawn(
        "nsenter",
        &[
            "-t",
            upstream_pid.as_str(),
            "-n",
            "socat",
            "TCP-LISTEN:443,fork,reuseaddr",
            "ECHO",
        ],
    );
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(
        echo_round_trip(client_ns.pid(), "192.0.30.10", "203.0.130.20"),
        "ping",
        "routed control traffic did not pass before enforcement"
    );

    // An external flowtable with a forward-chain user must surface in the
    // daemon's read-only coexistence warnings. The object is created before
    // the daemon starts so the first inventory scan sees it. Some sandboxed
    // kernels lack the flow offload expression; in that case the flowtable
    // sub-check is skipped explicitly rather than faked.
    let flowtable_created = {
        let script = "table inet extflow {\n  flowtable ft {\n    hook ingress priority filter\n    devices = { vldrlan }\n  }\n  chain forward {\n    type filter hook forward priority filter; policy accept;\n    ip protocol tcp flow add @ft\n  }\n}\n";
        let path = std::env::temp_dir().join(format!("snm-extflow-{}.nft", std::process::id()));
        std::fs::write(&path, script).expect("write external flowtable nft script");
        let output = Command::new("nft")
            .args(["-f", path.to_str().expect("utf8 nft path")])
            .output()
            .expect("apply external flowtable nft script");
        let _ = std::fs::remove_file(&path);
        if !output.status.success() {
            eprintln!(
                "external flowtable could not be created in this sandbox; skipping flowtable-warning sub-check: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        output.status.success()
    };

    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str().to_string();
    let namespace = namespace.as_str();

    // Statically invalid LAN DNS configurations are rejected at the API:
    // overlapping subnets can never be a valid client ACL.
    let overlapping = snm_core::LanDnsConfig {
        enabled: true,
        interface: "vldrlan".into(),
        listen_address: "192.0.30.1".into(),
        allowed_subnets: vec!["192.0.30.0/25".into(), "192.0.30.0/24".into()],
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallLanDnsConfig {
            config: overlapping,
        },
    )
    .expect("overlapping LAN DNS response");
    assert!(
        matches!(response, IpcResult::Error { .. }),
        "overlapping LAN DNS client subnets were accepted: {response:?}"
    );
    let default_route = snm_core::LanDnsConfig {
        enabled: true,
        interface: "vldrlan".into(),
        listen_address: "192.0.30.1".into(),
        allowed_subnets: vec!["0.0.0.0/0".into()],
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallLanDnsConfig {
            config: default_route,
        },
    )
    .expect("default-route LAN DNS response");
    assert!(
        matches!(response, IpcResult::Error { .. }),
        "an open-resolver default-route LAN DNS subnet was accepted: {response:?}"
    );

    // A statically valid listen address that is not assigned to the named
    // interface must produce an explicit inactive status, never a broader
    // fallback listener.
    let unassigned = snm_core::LanDnsConfig {
        enabled: true,
        interface: "vldrlan".into(),
        listen_address: "192.0.30.99".into(),
        allowed_subnets: vec!["192.0.30.0/24".into()],
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallLanDnsConfig { config: unassigned },
    )
    .expect("unassigned LAN DNS response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("unexpected unassigned LAN DNS response: {response:?}");
    };
    assert!(
        !status.lan_dns.active,
        "unassigned listen address must not become active: {:?}",
        status.lan_dns
    );
    assert!(
        status.lan_dns.detail.contains("192.0.30.99")
            && status.lan_dns.detail.contains("no broader listener"),
        "unassigned listen address needs an explicit no-fallback detail: {:?}",
        status.lan_dns.detail
    );
    assert!(
        status.lan_dns.bound_addresses.is_empty(),
        "an invalid LAN configuration must not bind anything: {:?}",
        status.lan_dns.bound_addresses
    );

    // A real bind failure must also be explicit and must not leave a UDP-only
    // half-listener behind. Occupy only TCP/53 on the exact LAN address: the
    // UDP bind can succeed first, so this exercises the cleanup path.
    let tcp_occupant = ChildProcess::spawn(
        "socat",
        &["TCP-LISTEN:53,bind=192.0.30.1,fork,reuseaddr", "ECHO"],
    );
    let occupant_deadline = Instant::now() + Duration::from_secs(3);
    while std::net::TcpStream::connect(("192.0.30.1", 53)).is_err() {
        assert!(
            Instant::now() < occupant_deadline,
            "TCP LAN DNS occupant did not become ready"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let occupied = snm_core::LanDnsConfig {
        enabled: true,
        interface: "vldrlan".into(),
        listen_address: "192.0.30.1".into(),
        allowed_subnets: vec!["192.0.30.10/32".into()],
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallLanDnsConfig { config: occupied },
    )
    .expect("occupied LAN DNS response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("unexpected occupied LAN DNS response: {response:?}");
    };
    assert!(
        !status.lan_dns.active,
        "an occupied LAN endpoint must not become active: {:?}",
        status.lan_dns
    );
    assert!(
        status
            .lan_dns
            .detail
            .contains("cannot bind exact LAN DNS TCP endpoint")
            && status.lan_dns.detail.contains("no broader listener"),
        "occupied endpoint needs an explicit no-fallback detail: {:?}",
        status.lan_dns.detail
    );
    assert!(
        status.lan_dns.bound_addresses.is_empty(),
        "TCP bind failure must not leave a UDP half-listener: {:?}",
        status.lan_dns.bound_addresses
    );
    let udp_half_listener = dig_ns(client_ns.pid(), None, "192.0.30.1", "blocked.test", false);
    assert!(
        !udp_half_listener.contains("Got answer")
            && !udp_half_listener.contains("SERVER: 192.0.30.1#53"),
        "TCP bind failure left a UDP LAN DNS half-listener answering:\n{udp_half_listener}"
    );
    drop(tcp_occupant);
    std::thread::sleep(Duration::from_millis(150));

    // Valid exact-address LAN DNS configuration.
    let valid = snm_core::LanDnsConfig {
        enabled: true,
        interface: "vldrlan".into(),
        listen_address: "192.0.30.1".into(),
        allowed_subnets: vec!["192.0.30.10/32".into()],
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallLanDnsConfig { config: valid },
    )
    .expect("valid LAN DNS response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("unexpected valid LAN DNS response: {response:?}");
    };
    assert!(
        status.lan_dns.active,
        "valid LAN DNS did not become active: {:?}",
        status.lan_dns
    );
    assert_eq!(
        status.lan_dns.bound_addresses,
        vec!["192.0.30.1:53".to_string()],
        "LAN DNS must bind exactly the configured endpoint: {:?}",
        status.lan_dns.bound_addresses
    );

    // Threat-domain intelligence must flow through the same resolver pipeline
    // for LAN clients once the firewall master switch is on.
    let threat = snm_core::ThreatFirewallConfig {
        enabled: true,
        revision: 1,
        domains: vec!["blocked.test".into()],
        ..Default::default()
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallThreatIntel { config: threat },
    )
    .expect("threat config response");
    assert!(
        matches!(response, IpcResult::FirewallStatus(_)),
        "{response:?}"
    );

    // Forwarding zones over the two router interfaces, permissive policy.
    let forwarding = snm_core::FirewallForwardingConfig {
        enabled: true,
        policy: snm_core::ForwardingPolicy::Accept,
        zones: vec![
            snm_core::ForwardingZone {
                id: "lan".into(),
                name: "LAN".into(),
                enabled: true,
                interfaces: vec!["vldrlan".into()],
                note: String::new(),
            },
            snm_core::ForwardingZone {
                id: "wan".into(),
                name: "WAN".into(),
                enabled: true,
                interfaces: vec!["vldrwan".into()],
                note: String::new(),
            },
        ],
        device_rules: Vec::new(),
    };
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallForwardingConfig { config: forwarding },
    )
    .expect("forwarding config response");
    assert!(
        matches!(response, IpcResult::FirewallStatus(_)),
        "{response:?}"
    );
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: true },
    )
    .expect("enable firewall response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("firewall enable failed or was invalid: {response:?}");
    };
    assert!(status.active, "firewall did not become active: {status:?}");

    // Wait for the first forwarding-traffic kernel sample. This sample is the
    // new-device baseline and must complete before any forwarded traffic is
    // generated so the client address is guaranteed to be new.
    let baseline_deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let status = firewall_status(namespace);
        if status.forwarding_traffic.available && status.forwarding_traffic.scanned_unix_ms > 0 {
            break;
        }
        assert!(
            Instant::now() < baseline_deadline,
            "first forwarding traffic sample never completed: {:?}",
            status.forwarding_traffic
        );
        std::thread::sleep(Duration::from_millis(150));
    }

    // LAN DNS serving: allowed client source gets a threat-blocked zero
    // answer over UDP and TCP, proving both the listener and the shared
    // filtering pipeline. Disallowed sources get silence, as does the same
    // router address on the non-LAN interface.
    let udp_allowed = dig_ns(client_ns.pid(), None, "192.0.30.1", "blocked.test", false);
    assert!(
        udp_allowed.contains("status: NOERROR") && udp_allowed.contains("0.0.0.0"),
        "allowed LAN client did not receive the threat-blocked zero answer over UDP:\n{udp_allowed}"
    );
    let tcp_allowed = dig_ns(client_ns.pid(), None, "192.0.30.1", "blocked.test", true);
    assert!(
        tcp_allowed.contains("status: NOERROR") && tcp_allowed.contains("0.0.0.0"),
        "allowed LAN client did not receive the threat-blocked zero answer over TCP:\n{tcp_allowed}"
    );
    let udp_denied = dig_ns(
        client_ns.pid(),
        Some("192.0.30.11"),
        "192.0.30.1",
        "blocked.test",
        false,
    );
    assert!(
        !udp_denied.contains("status: NOERROR") && !udp_denied.contains("0.0.0.0"),
        "client outside the allowed subnets was answered over UDP:\n{udp_denied}"
    );
    let tcp_denied = dig_ns(
        client_ns.pid(),
        Some("192.0.30.11"),
        "192.0.30.1",
        "blocked.test",
        true,
    );
    assert!(
        !tcp_denied.contains("status: NOERROR") && !tcp_denied.contains("0.0.0.0"),
        "client outside the allowed subnets was answered over TCP:\n{tcp_denied}"
    );
    let wan_side = dig_ns(
        upstream_ns.pid(),
        None,
        "203.0.130.1",
        "blocked.test",
        false,
    );
    assert!(
        !wan_side.contains("status: NOERROR") && !wan_side.contains("0.0.0.0"),
        "LAN DNS answered on the non-LAN router address, so the listener is broader than configured:\n{wan_side}"
    );

    // Forwarded traffic from the client: passes under the permissive policy,
    // then appears exactly once as a newly seen forwarded device.
    assert_eq!(
        echo_round_trip(client_ns.pid(), "192.0.30.10", "203.0.130.20"),
        "ping",
        "forwarded echo did not pass under the Accept policy"
    );
    let detect_deadline = Instant::now() + Duration::from_secs(20);
    let detected = loop {
        let status = firewall_status(namespace);
        if !status.new_forwarded_devices.is_empty() {
            break status.new_forwarded_devices;
        }
        assert!(
            Instant::now() < detect_deadline,
            "new forwarded device was never reported; traffic: {:?}",
            status.forwarding_traffic
        );
        std::thread::sleep(Duration::from_millis(400));
    };
    assert!(
        detected
            .iter()
            .any(|device| device.address == "192.0.30.10" && device.family == "IPv4"),
        "new-device report does not contain the client address: {detected:?}"
    );
    assert!(
        detected.iter().all(|device| device.first_seen_unix_ms > 0),
        "new-device observations need real timestamps: {detected:?}"
    );
    assert!(
        firewall_status(namespace).new_forwarded_devices.is_empty(),
        "new-device observations must drain exactly once"
    );

    // Zone accounting and bounded top-talker visibility for the same traffic.
    let counters_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let status = firewall_status(namespace);
        let lan = status
            .forwarding_traffic
            .zone_counters
            .iter()
            .find(|counter| counter.zone_id == "lan");
        let talker_seen = status
            .forwarding_traffic
            .top_talkers
            .iter()
            .any(|talker| talker.address == "192.0.30.10" && talker.packets > 0);
        if lan.is_some_and(|counter| counter.ingress_packets > 0) && talker_seen {
            break;
        }
        assert!(
            Instant::now() < counters_deadline,
            "zone/talker counters never observed the client traffic: {:?}",
            status.forwarding_traffic
        );
        std::thread::sleep(Duration::from_millis(400));
    }

    // Established flows survive a later restrictive policy, new forwarding is
    // dropped, and ICMPv6 remains explicitly accepted. The persistent client
    // runs in a thread that enters only the client network namespace.
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let client_pid_for_thread = client_ns.pid();
    let persistent = std::thread::spawn(move || {
        use std::io::{Read, Write};
        use std::os::unix::io::AsRawFd;
        let result = (|| -> Result<(std::net::TcpStream,), String> {
            let ns = std::fs::File::open(format!("/proc/{client_pid_for_thread}/ns/net"))
                .map_err(|e| format!("open client netns: {e}"))?;
            if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                return Err(format!(
                    "setns client netns: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut stream = std::net::TcpStream::connect(("203.0.130.20", 443))
                .map_err(|e| format!("persistent connect: {e}"))?;
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .map_err(|e| e.to_string())?;
            stream.write_all(b"one\n").map_err(|e| e.to_string())?;
            let mut buf = [0_u8; 4];
            stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
            if &buf != b"one\n" {
                return Err(format!("bad first echo: {buf:?}"));
            }
            Ok((stream,))
        })();
        match result {
            Ok((mut stream,)) => {
                let _ = ready_tx.send(Ok(()));
                if go_rx.recv_timeout(Duration::from_secs(30)).is_err() {
                    let _ = done_tx.send(Err("never signalled for second exchange".into()));
                    return;
                }
                use std::io::{Read, Write};
                let second = (|| -> Result<(), String> {
                    stream.write_all(b"two\n").map_err(|e| e.to_string())?;
                    let mut buf = [0_u8; 4];
                    stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
                    if &buf != b"two\n" {
                        return Err(format!("bad second echo: {buf:?}"));
                    }
                    Ok(())
                })();
                let _ = done_tx.send(second);
            }
            Err(e) => {
                let _ = ready_tx.send(Err(e));
            }
        }
    });
    match ready_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(())) => {}
        other => panic!(
            "persistent client connection was not established before the Drop policy: {other:?}"
        ),
    }

    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallForwardingConfig {
            config: snm_core::FirewallForwardingConfig {
                enabled: true,
                policy: snm_core::ForwardingPolicy::Drop,
                zones: vec![
                    snm_core::ForwardingZone {
                        id: "lan".into(),
                        name: "LAN".into(),
                        enabled: true,
                        interfaces: vec!["vldrlan".into()],
                        note: String::new(),
                    },
                    snm_core::ForwardingZone {
                        id: "wan".into(),
                        name: "WAN".into(),
                        enabled: true,
                        interfaces: vec!["vldrwan".into()],
                        note: String::new(),
                    },
                ],
                device_rules: Vec::new(),
            },
        },
    )
    .expect("drop policy response");
    let IpcResult::FirewallStatus(status) = response else {
        panic!("unexpected drop policy response: {response:?}");
    };
    if status.pending_confirmation {
        let response = snm_ipc::request_with_namespace(namespace, IpcCommand::ConfirmFirewallApply)
            .expect("confirm drop policy");
        assert!(
            matches!(response, IpcResult::FirewallStatus(_)),
            "{response:?}"
        );
    }
    std::thread::sleep(Duration::from_millis(300));

    let _ = go_tx.send(());
    match done_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(())) => {}
        other => panic!("established flow did not survive the Drop policy: {other:?}"),
    }
    let _ = persistent.join();
    assert_eq!(
        echo_round_trip(client_ns.pid(), "192.0.30.10", "203.0.130.20"),
        "",
        "new forwarded traffic was not dropped under the Drop policy"
    );
    let ping6 = run_ns(
        client_ns.pid(),
        &[
            "sh",
            "-c",
            "ping -6 -c 1 -W 2 fd31::20 >/dev/null 2>&1 && echo ok || echo fail",
        ],
    );
    assert_eq!(
        ping6.trim(),
        "ok",
        "forwarded ICMPv6 echo did not pass under the Drop policy"
    );

    // Read-only flowtable-offload coexistence warning.
    if flowtable_created {
        let flowtable_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let status = firewall_status(namespace);
            if status
                .warnings
                .iter()
                .any(|warning| warning.contains("flowtable") && warning.contains("extflow"))
            {
                break;
            }
            assert!(
                Instant::now() < flowtable_deadline,
                "external flowtable warning never surfaced: {:?}",
                status.warnings
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    // LAN DNS stays independent: disabling the firewall leaves the resolver
    // serving, and disable-all recovers without LAN DNS being required for
    // baseline operation.
    let response = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallEnabled { enabled: false },
    )
    .expect("disable firewall response");
    assert!(
        matches!(response, IpcResult::FirewallStatus(_)),
        "{response:?}"
    );
    // Threat-domain blocking is intentionally gated on the firewall master
    // switch, so with the firewall disabled the same name is forwarded
    // upstream instead of zero-answered. The sandbox upstream is unreachable,
    // producing SERVFAIL — but receiving any answer at all from 192.0.30.1
    // proves the LAN listener kept serving without the firewall running.
    let udp_after = dig_ns(client_ns.pid(), None, "192.0.30.1", "blocked.test", false);
    assert!(
        udp_after.contains("Got answer") && udp_after.contains("SERVER: 192.0.30.1#53"),
        "LAN DNS did not keep serving with the firewall disabled:\n{udp_after}"
    );

    let report = snm_ipc::request_with_namespace(namespace, IpcCommand::DisableAll)
        .expect("disable-all response");
    let IpcResult::DisableReport(report) = report else {
        panic!("unexpected disable-all response: {report:?}");
    };
    assert!(report.firewall_removed, "report: {report:?}");
}

#[test]
fn cli_usage_and_json_hello_match_daemon_ipc_namespace() {
    let daemon = TestDaemon::start();
    let usage = Command::new(env!("CARGO_BIN_EXE_spacenetmond"))
        .output()
        .expect("run daemon CLI without arguments");
    assert_eq!(usage.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&usage.stderr);
    assert!(stderr.contains("Usage:"), "{stderr}");
    assert!(stderr.contains("spacenetmond run"), "{stderr}");

    let hello = Command::new(env!("CARGO_BIN_EXE_spacenetmond"))
        .arg("hello")
        .env("SNM_IPC_NAMESPACE", &daemon.namespace)
        .env("SNM_IPC_DIR", &daemon.ipc_dir)
        .output()
        .expect("run daemon CLI hello");
    assert!(
        hello.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&hello.stdout),
        String::from_utf8_lossy(&hello.stderr)
    );
    let stdout = String::from_utf8_lossy(&hello.stdout);
    assert!(stdout.contains("hello_ok"), "{stdout}");
    assert!(stdout.contains("protocol_version"), "{stdout}");
}

#[test]
fn firewall_policy_and_mode_ipc_validation_errors_are_explicit() {
    let daemon = TestDaemon::start();
    let namespace = daemon.namespace.as_str();

    let invalid_policy = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallInputPolicy {
            policy: "invalid-policy".into(),
        },
    )
    .expect("invalid input-policy response");
    let IpcResult::Error { code, message } = invalid_policy else {
        panic!("invalid input policy must fail explicitly: {invalid_policy:?}");
    };
    assert_eq!(code, "firewall_failed");
    assert!(message.contains("unsupported input policy"), "{message}");

    let valid_policy = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallInputPolicy {
            policy: "drop".into(),
        },
    )
    .expect("valid input-policy response");
    let IpcResult::FirewallStatus(status) = valid_policy else {
        panic!("valid input policy must return firewall status: {valid_policy:?}");
    };
    assert_eq!(status.input_policy, "drop");

    let invalid_mode = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallMode {
            mode: "invalid-mode".into(),
        },
    )
    .expect("invalid mode response");
    let IpcResult::Error { code, message } = invalid_mode else {
        panic!("invalid firewall mode must fail explicitly: {invalid_mode:?}");
    };
    assert_eq!(code, "firewall_failed");
    assert!(message.contains("unsupported firewall mode"), "{message}");

    let valid_mode = snm_ipc::request_with_namespace(
        namespace,
        IpcCommand::SetFirewallMode {
            mode: "silent_allow".into(),
        },
    )
    .expect("valid mode response");
    let IpcResult::FirewallStatus(status) = valid_mode else {
        panic!("valid firewall mode must return firewall status: {valid_mode:?}");
    };
    assert_eq!(status.mode, "silent_allow");
}
