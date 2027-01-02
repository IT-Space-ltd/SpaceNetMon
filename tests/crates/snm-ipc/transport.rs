use interprocess::local_socket::{ListenerNonblockingMode, ListenerOptions, prelude::*};
use serde::{Serialize, Serializer};
use snm_core::IPC_PROTOCOL_VERSION;
use snm_ipc::{
    IpcCommand, IpcResult, SOCKET_BASENAME, WireRequest, WireResponse, endpoint_name,
    endpoint_name_for, endpoint_path, endpoint_path_for, error_result, read_frame, request,
    request_with_namespace, write_frame,
};
use std::io;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

static ENV_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn endpoint_names_and_paths_follow_the_selected_namespace() {
    let _env_guard = ENV_LOCK.lock().expect("environment lock is not poisoned");
    let namespace = format!("snm-ipc-endpoint-test-{}", std::process::id());
    endpoint_name_for(&namespace).expect("custom namespace produces a local socket name");
    let previous_namespace = std::env::var("SNM_IPC_NAMESPACE").ok();
    unsafe {
        std::env::remove_var("SNM_IPC_NAMESPACE");
    }
    let ambient_name = endpoint_name();
    let ambient_path = endpoint_path();
    unsafe {
        if let Some(previous) = previous_namespace {
            std::env::set_var("SNM_IPC_NAMESPACE", previous);
        } else {
            std::env::remove_var("SNM_IPC_NAMESPACE");
        }
    }
    ambient_name.expect("ambient namespace produces a local socket name");
    assert_eq!(ambient_path, endpoint_path_for(SOCKET_BASENAME));
    #[cfg(unix)]
    {
        assert_eq!(
            endpoint_path_for(&namespace).file_name().unwrap(),
            format!("{namespace}.sock").as_str()
        );
    }
    #[cfg(windows)]
    {
        assert_eq!(
            endpoint_path_for(&namespace),
            std::path::PathBuf::from(format!(r"\\.\pipe\{namespace}"))
        );
    }
}

struct FailingSerialize;

impl Serialize for FailingSerialize {
    fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        Err(<S::Error as serde::ser::Error>::custom(
            "intentional serialization failure",
        ))
    }
}

#[test]
fn serialization_and_decode_failures_are_invalid_data_not_panics() {
    let error = write_frame(Vec::new(), &FailingSerialize)
        .expect_err("serialization failure must be surfaced");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(
        error
            .to_string()
            .contains("intentional serialization failure")
    );

    let mut malformed = 2u32.to_le_bytes().to_vec();
    malformed.extend_from_slice(b"{}");
    let error = read_frame::<_, WireResponse>(&malformed[..])
        .expect_err("syntactically valid JSON with the wrong shape must be rejected");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);

    let rendered = error_result("test_code", "test message");
    match rendered {
        IpcResult::Error { code, message } => {
            assert_eq!(code, "test_code");
            assert_eq!(message, "test message");
        }
        other => panic!("error_result must produce an error response, got {other:?}"),
    }
}

fn accept_with_timeout(listener: &LocalSocketListener) -> LocalSocketStream {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok(stream) => return stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for IPC client"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accept one client: {error}"),
        }
    }
}

fn unique_namespace(label: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time is after the Unix epoch")
        .as_nanos();
    format!("snm-ipc-{label}-{}-{nanos}", std::process::id())
}

#[test]
fn request_roundtrips_a_frame_over_a_real_local_socket() {
    let namespace = unique_namespace("roundtrip");
    let listener = ListenerOptions::new()
        .name(endpoint_name_for(&namespace).expect("test socket name"))
        .reclaim_name(true)
        .nonblocking(ListenerNonblockingMode::Accept)
        .create_sync()
        .expect("create local IPC listener");

    let server = thread::spawn(move || {
        let stream = accept_with_timeout(&listener);
        let request: WireRequest = read_frame(&stream).expect("read request frame");
        assert_eq!(request.version, IPC_PROTOCOL_VERSION);
        assert!(matches!(request.command, IpcCommand::Status));
        write_frame(
            &stream,
            &WireResponse {
                version: IPC_PROTOCOL_VERSION,
                result: IpcResult::Ack,
            },
        )
        .expect("write response frame");
    });

    let _env_guard = ENV_LOCK.lock().expect("environment lock is not poisoned");
    let previous_namespace = std::env::var("SNM_IPC_NAMESPACE").ok();
    unsafe {
        std::env::set_var("SNM_IPC_NAMESPACE", &namespace);
    }
    let outcome = request(IpcCommand::Status);
    unsafe {
        if let Some(previous) = previous_namespace {
            std::env::set_var("SNM_IPC_NAMESPACE", previous);
        } else {
            std::env::remove_var("SNM_IPC_NAMESPACE");
        }
    }
    let server_result = server.join();
    let response = outcome.expect("local socket request succeeds");
    assert!(matches!(response, IpcResult::Ack));
    server_result.expect("server thread completes");
}

#[cfg(target_os = "linux")]
struct RemovedNamespaceEnvGuard {
    previous: Option<std::ffi::OsString>,
}

#[cfg(target_os = "linux")]
impl RemovedNamespaceEnvGuard {
    fn remove() -> Self {
        let previous = std::env::var_os("SNM_IPC_NAMESPACE");
        unsafe {
            std::env::remove_var("SNM_IPC_NAMESPACE");
        }
        Self { previous }
    }
}

#[cfg(target_os = "linux")]
impl Drop for RemovedNamespaceEnvGuard {
    fn drop(&mut self) {
        unsafe {
            if let Some(previous) = self.previous.take() {
                std::env::set_var("SNM_IPC_NAMESPACE", previous);
            } else {
                std::env::remove_var("SNM_IPC_NAMESPACE");
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn request_without_a_namespace_uses_the_default_endpoint() {
    let listener = match ListenerOptions::new()
        .name(endpoint_name_for(SOCKET_BASENAME).expect("default socket name"))
        .reclaim_name(true)
        .nonblocking(ListenerNonblockingMode::Accept)
        .create_sync()
    {
        Ok(listener) => listener,
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
            eprintln!("skipping default-endpoint request test: endpoint is already in use");
            return;
        }
        Err(error) => panic!("create default IPC listener: {error}"),
    };

    let server = thread::spawn(move || {
        let stream = accept_with_timeout(&listener);
        let request: WireRequest = read_frame(&stream).expect("read request frame");
        assert_eq!(request.version, IPC_PROTOCOL_VERSION);
        assert!(matches!(request.command, IpcCommand::Status));
        write_frame(
            &stream,
            &WireResponse {
                version: IPC_PROTOCOL_VERSION,
                result: IpcResult::Ack,
            },
        )
        .expect("write response frame");
    });

    let _env_guard = ENV_LOCK.lock().expect("environment lock is not poisoned");
    let _namespace_guard = RemovedNamespaceEnvGuard::remove();
    let outcome = request(IpcCommand::Status);
    drop(_namespace_guard);
    let server_result = server.join();
    let response = outcome.expect("default-endpoint local socket request succeeds");
    assert!(matches!(response, IpcResult::Ack));
    server_result.expect("server thread completes");
}

#[test]
fn protocol_mismatch_is_reported_as_an_ipc_error_result() {
    let namespace = unique_namespace("protocol-mismatch");
    let listener = ListenerOptions::new()
        .name(endpoint_name_for(&namespace).expect("test socket name"))
        .reclaim_name(true)
        .nonblocking(ListenerNonblockingMode::Accept)
        .create_sync()
        .expect("create local IPC listener");

    let server = thread::spawn(move || {
        let stream = accept_with_timeout(&listener);
        let _request: WireRequest = read_frame(&stream).expect("read request frame");
        write_frame(
            &stream,
            &WireResponse {
                version: IPC_PROTOCOL_VERSION + 1,
                result: IpcResult::Ack,
            },
        )
        .expect("write mismatched response frame");
    });

    let outcome = request_with_namespace(&namespace, IpcCommand::Status);
    let server_result = server.join();
    let response = outcome.expect("mismatch is a typed IPC result, not a transport failure");
    match response {
        IpcResult::Error { code, message } => {
            assert_eq!(code, "protocol_mismatch");
            assert!(message.contains("unsupported daemon IPC protocol"));
        }
        other => panic!("protocol mismatch must produce an error result, got {other:?}"),
    }
    server_result.expect("server thread completes");
}
