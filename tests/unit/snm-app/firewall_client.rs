use super::*;

#[cfg(target_os = "linux")]
mod ipc_testsupport {
    use snm_core::IPC_PROTOCOL_VERSION;
    use snm_ipc::{WireRequest, WireResponse, read_frame, write_frame};
    use std::ffi::OsString;
    use std::os::unix::io::FromRawFd;
    use std::os::unix::net::UnixStream;
    use std::thread::JoinHandle;

    pub struct IpcEnvLock {
        fd: libc::c_int,
    }

    impl Drop for IpcEnvLock {
        fn drop(&mut self) {
            unsafe {
                libc::flock(self.fd, libc::LOCK_UN);
                libc::close(self.fd);
            }
        }
    }

    pub fn ipc_env_lock() -> IpcEnvLock {
        unsafe {
            let fd = libc::open(
                c"/tmp/spacenetmon-ipc-env-test.lock".as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC,
                0o600,
            );
            assert!(fd >= 0, "open IPC environment test lock");
            assert_eq!(
                libc::flock(fd, libc::LOCK_EX),
                0,
                "lock IPC environment test lock"
            );
            IpcEnvLock { fd }
        }
    }

    pub struct NamespaceEnvGuard {
        original: Option<OsString>,
    }

    impl NamespaceEnvGuard {
        pub fn replace(value: &str) -> Self {
            let original = std::env::var_os("SNM_IPC_NAMESPACE");
            unsafe { std::env::set_var("SNM_IPC_NAMESPACE", value) };
            Self { original }
        }
    }

    impl Drop for NamespaceEnvGuard {
        fn drop(&mut self) {
            if let Some(original) = self.original.take() {
                unsafe { std::env::set_var("SNM_IPC_NAMESPACE", original) };
            } else {
                unsafe { std::env::remove_var("SNM_IPC_NAMESPACE") };
            }
        }
    }

    pub fn unique_namespace(prefix: &str) -> String {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        format!(
            "snm-{prefix}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )
    }

    fn bind_abstract_listener(namespace: &str) -> libc::c_int {
        let bytes = namespace.as_bytes();
        assert!(!bytes.is_empty());
        unsafe {
            let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            assert!(fd >= 0, "create abstract-namespace test listener");
            let mut address: libc::sockaddr_un = std::mem::zeroed();
            address.sun_family = libc::AF_UNIX as libc::sa_family_t;
            assert!(bytes.len() + 1 <= address.sun_path.len());
            address.sun_path[0] = 0;
            for (index, byte) in bytes.iter().enumerate() {
                address.sun_path[index + 1] = *byte as libc::c_char;
            }
            let address_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + bytes.len())
                as libc::socklen_t;
            assert_eq!(
                libc::bind(
                    fd,
                    &address as *const libc::sockaddr_un as *const libc::sockaddr,
                    address_len,
                ),
                0,
                "bind abstract-namespace test listener"
            );
            assert_eq!(libc::listen(fd, 8), 0, "listen on test daemon socket");
            fd
        }
    }

    pub fn spawn_error_daemon(
        namespace: &str,
        request_count: usize,
    ) -> JoinHandle<Vec<serde_json::Value>> {
        let listener = bind_abstract_listener(namespace);
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..request_count {
                let connection =
                    unsafe { libc::accept(listener, std::ptr::null_mut(), std::ptr::null_mut()) };
                assert!(connection >= 0, "accept test client connection");
                let stream = unsafe { UnixStream::from_raw_fd(connection) };
                let request: WireRequest = read_frame(&stream).expect("read IPC request");
                seen.push(serde_json::to_value(&request.command).expect("serialize command"));
                write_frame(
                    &stream,
                    &WireResponse {
                        version: IPC_PROTOCOL_VERSION,
                        result: snm_ipc::IpcResult::Error {
                            code: "test-code".into(),
                            message: "daemon failure".into(),
                        },
                    },
                )
                .expect("write IPC error response");
            }
            unsafe { libc::close(listener) };
            seen
        })
    }

    pub fn command_names(seen: &[serde_json::Value]) -> Vec<String> {
        seen.iter()
            .map(|command| {
                command["command"]
                    .as_str()
                    .expect("command kind")
                    .to_string()
            })
            .collect()
    }
}

#[cfg(target_os = "linux")]
use ipc_testsupport::{
    NamespaceEnvGuard, command_names, ipc_env_lock, spawn_error_daemon, unique_namespace,
};

#[cfg(target_os = "linux")]
#[test]
fn firewall_client_sends_exact_commands_and_propagates_daemon_errors() {
    let _env_lock = ipc_env_lock();
    let namespace = unique_namespace("fw-client");
    let _namespace_guard = NamespaceEnvGuard::replace(&namespace);
    let server = spawn_error_daemon(&namespace, 26);

    let errors = vec![
        status().unwrap_err().to_string(),
        set_enabled(true).unwrap_err().to_string(),
        set_input_policy("drop").unwrap_err().to_string(),
        set_mode("ask").unwrap_err().to_string(),
        set_prompt_fail_open(false).unwrap_err().to_string(),
        set_prompt_timeout_seconds(45).unwrap_err().to_string(),
        create_rule_group("group".into()).unwrap_err().to_string(),
        rename_rule_group("old".into(), "new".into())
            .unwrap_err()
            .to_string(),
        set_rule_group_enabled("group".into(), false)
            .unwrap_err()
            .to_string(),
        delete_rule_group("group".into()).unwrap_err().to_string(),
        replace_inbound_services(Vec::new())
            .unwrap_err()
            .to_string(),
        replace_rules(Vec::new()).unwrap_err().to_string(),
        set_forwarding_config(Default::default())
            .unwrap_err()
            .to_string(),
        replace_forwarded_device_rules(Vec::new())
            .unwrap_err()
            .to_string(),
        set_threat_intel(Default::default())
            .unwrap_err()
            .to_string(),
        set_dns_bypass(Default::default()).unwrap_err().to_string(),
        set_lan_dns_config(Default::default())
            .unwrap_err()
            .to_string(),
        confirm_apply().unwrap_err().to_string(),
        rollback_apply().unwrap_err().to_string(),
        disable_all().unwrap_err().to_string(),
        prompts().unwrap_err().to_string(),
        decide_prompt("prompt-id".into(), FirewallPromptDecision::once(true))
            .unwrap_err()
            .to_string(),
        tls_status().unwrap_err().to_string(),
        set_tls_config(Default::default()).unwrap_err().to_string(),
        rotate_tls_ca().unwrap_err().to_string(),
        export_tls_ca().unwrap_err().to_string(),
    ];
    assert!(
        errors
            .iter()
            .all(|error| error == "test-code: daemon failure")
    );

    let seen = server.join().expect("fake firewall daemon");
    assert_eq!(
        command_names(&seen),
        [
            "firewall_status",
            "set_firewall_enabled",
            "set_firewall_input_policy",
            "set_firewall_mode",
            "set_firewall_prompt_fail_open",
            "set_firewall_prompt_timeout",
            "create_firewall_rule_group",
            "rename_firewall_rule_group",
            "set_firewall_rule_group_enabled",
            "delete_firewall_rule_group",
            "replace_firewall_inbound_services",
            "replace_firewall_rules",
            "set_firewall_forwarding_config",
            "replace_forwarded_device_rules",
            "set_firewall_threat_intel",
            "set_firewall_dns_bypass",
            "set_firewall_lan_dns_config",
            "confirm_firewall_apply",
            "rollback_firewall_apply",
            "disable_all",
            "firewall_prompts",
            "decide_firewall_prompt",
            "tls_inspection_status",
            "set_tls_inspection_config",
            "rotate_tls_inspection_ca",
            "export_tls_inspection_ca",
        ]
    );
    assert_eq!(seen[1]["enabled"], true);
    assert_eq!(seen[2]["policy"], "drop");
    assert_eq!(seen[3]["mode"], "ask");
    assert_eq!(seen[5]["seconds"], 45);
    assert_eq!(seen[6]["name"], "group");
    assert_eq!(seen[7]["old_name"], "old");
    assert_eq!(seen[7]["new_name"], "new");
    assert_eq!(seen[21]["id"], "prompt-id");
    assert_eq!(seen[21]["decision"]["allow"], true);
}

#[test]
fn firewall_response_mapping_rejects_unexpected_daemon_results() {
    let error = firewall_status(snm_ipc::IpcResult::Ack).expect_err("unexpected response");
    assert!(error.contains("unexpected daemon response"));
    let error = tls_status_result(snm_ipc::IpcResult::Ack).expect_err("unexpected response");
    assert!(error.contains("unexpected daemon response"));
}
