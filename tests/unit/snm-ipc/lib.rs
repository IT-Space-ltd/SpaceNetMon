use super::*;

#[test]
fn request_envelope_roundtrip() {
    let req = WireRequest {
        version: IPC_PROTOCOL_VERSION,
        command: IpcCommand::Status,
    };
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &req).unwrap();
    let decoded: WireRequest = read_frame(&bytes[..]).unwrap();
    assert_eq!(decoded.version, IPC_PROTOCOL_VERSION);
    assert!(matches!(decoded.command, IpcCommand::Status));
}

#[test]
fn oversized_length_is_rejected() {
    let bytes = (MAX_FRAME_BYTES + 1).to_le_bytes();
    let err = read_frame::<_, WireRequest>(&bytes[..]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[cfg(unix)]
struct NamespaceEnvGuard {
    original: Option<std::ffi::OsString>,
}

#[cfg(unix)]
impl NamespaceEnvGuard {
    fn replace(value: std::ffi::OsString) -> Self {
        let original = std::env::var_os("SNM_IPC_NAMESPACE");
        unsafe { std::env::set_var("SNM_IPC_NAMESPACE", value) };
        Self { original }
    }
}

#[cfg(unix)]
impl Drop for NamespaceEnvGuard {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            unsafe { std::env::set_var("SNM_IPC_NAMESPACE", original) };
        } else {
            unsafe { std::env::remove_var("SNM_IPC_NAMESPACE") };
        }
    }
}

#[cfg(unix)]
#[test]
fn non_unicode_namespace_falls_back_to_the_default_endpoint() {
    use std::os::unix::ffi::OsStringExt;

    let _guard =
        NamespaceEnvGuard::replace(std::ffi::OsString::from_vec(vec![b's', b'n', b'm', 0xff]));
    let name = endpoint_name();
    let path = endpoint_path();

    name.expect("non-unicode namespace falls back to a valid endpoint name");
    assert_eq!(path, endpoint_path_for(SOCKET_BASENAME));
}
