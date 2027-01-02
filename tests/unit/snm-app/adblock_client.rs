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
fn adblock_client_sends_exact_commands_and_propagates_daemon_errors() {
    let _env_lock = ipc_env_lock();
    let namespace = unique_namespace("adblock-client");
    let _namespace_guard = NamespaceEnvGuard::replace(&namespace);
    let server = spawn_error_daemon(&namespace, 12);

    let errors = vec![
        status().unwrap_err().to_string(),
        set_enabled(true).unwrap_err().to_string(),
        test_domain("Example.COM".into()).unwrap_err().to_string(),
        replace_list(
            7,
            "list name",
            "license",
            "category",
            Some("https://example.test/list".into()),
            "content".into(),
        )
        .unwrap_err()
        .to_string(),
        remove_list(7).unwrap_err().to_string(),
        set_list_enabled(7, false).unwrap_err().to_string(),
        set_encrypted_dns_config(Default::default())
            .unwrap_err()
            .to_string(),
        set_encrypted_captive_portal(true).unwrap_err().to_string(),
        set_resolver_options(Some("0.0.0.0".into()), Some("off".into()))
            .unwrap_err()
            .to_string(),
        set_paused_until(1234).unwrap_err().to_string(),
        set_personal_list(true, "allow.example".into())
            .unwrap_err()
            .to_string(),
    ];
    assert!(
        errors
            .iter()
            .all(|error| error == "test-code: daemon failure")
    );
    assert_eq!(
        test_encrypted_dns().expect_err("encrypted DNS daemon failure"),
        "daemon failure"
    );

    let seen = server.join().expect("fake adblock daemon");
    assert_eq!(
        command_names(&seen),
        [
            "adblock_status",
            "set_adblock_enabled",
            "test_domain",
            "replace_adblock_list",
            "remove_adblock_list",
            "set_adblock_list_enabled",
            "set_encrypted_dns_config",
            "set_encrypted_dns_captive_portal",
            "set_adblock_resolver_options",
            "set_adblock_paused",
            "set_personal_adblock_list",
            "test_encrypted_dns",
        ]
    );
    assert_eq!(seen[1]["enabled"], true);
    assert_eq!(seen[2]["domain"], "Example.COM");
    assert_eq!(seen[3]["list_id"], 7);
    assert_eq!(seen[3]["name"], "list name");
    assert_eq!(seen[3]["license"], "license");
    assert_eq!(seen[3]["category"], "category");
    assert_eq!(seen[3]["url"], "https://example.test/list");
    assert_eq!(seen[3]["content"], "content");
    assert_eq!(seen[8]["blocked_answer"], "0.0.0.0");
    assert_eq!(seen[8]["query_log_mode"], "off");
    assert_eq!(seen[9]["paused_until_unix_ms"], 1234);
    assert_eq!(seen[10]["allow"], true);
    assert_eq!(seen[10]["content"], "allow.example");
}

#[test]
fn adblock_response_mapping_rejects_unexpected_daemon_results() {
    assert!(ack(snm_ipc::IpcResult::Ack).is_ok());
    let error = ack(snm_ipc::IpcResult::EncryptedDnsTest {
        message: "unexpected".into(),
    })
    .expect_err("unexpected response");
    assert!(error.contains("unexpected daemon response"));
}
