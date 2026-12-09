use interprocess::local_socket::{ConnectOptions, Stream};
use redb::{ReadableDatabase, ReadableTable};
use snm_ipc::{IpcCommand, IpcResult, WireRequest, WireResponse, read_frame, write_frame};
use std::process::{Child, Command};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TestDaemon {
    child: Child,
    namespace: String,
    state_dir: std::path::PathBuf,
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
        };
        this.wait_for_ipc();
        this
    }

    fn wait_for_ipc(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(8);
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
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.state_dir);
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
    assert!(report.kernel_objects_removed);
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
            url: None,
            content: "bad.example\n@@||allowed.bad.example^\n192.0.2.1\n".into(),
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
    assert_eq!(status.lists[0].domain_rules, 2);
    assert_eq!(status.network_rule_count, 1);
}
