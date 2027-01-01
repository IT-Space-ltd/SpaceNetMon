use super::*;

#[test]
fn tcp_flow_pid_selection_requires_the_exact_four_tuple() {
    let local = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 41000));
    let remote = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 8443));
    let wrong_remote = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 8444));
    let owners = [42_u32];
    let rows = [
        (local, wrong_remote, owners.as_slice()),
        (local, remote, owners.as_slice()),
    ];
    assert_eq!(select_tcp_flow_pid(rows, local, remote), Some(42));
    let empty: &[u32] = &[];
    assert_eq!(
        select_tcp_flow_pid([(local, remote, empty)], local, remote),
        None
    );
    assert_eq!(
        select_tcp_flow_pid([(local, remote, owners.as_slice())], local, wrong_remote),
        None
    );
}

#[test]
fn macos_libproc_network_order_fields_decode_to_host_values() {
    // A 127.0.0.1 sockaddr memory image read as a little-endian u32 is
    // numerically 0x0100007f; converting it back as big-endian yields
    // the host-order IPv4 value used by SocketAddr. Likewise a memory
    // image for TCP port 443 reads numerically as 0xbb01.
    assert_eq!(macos_ipv4_addr(0x0100_007f), std::net::Ipv4Addr::LOCALHOST);
    assert_eq!(macos_socket_port(0x0000_bb01), 443);
}

#[test]
fn windows_verbatim_identity_paths_normalize_without_changing_unc_targets() {
    assert_eq!(
        normalize_platform_identity_path(r"\\?\C:\Apps\tool.exe".into()),
        r"C:\Apps\tool.exe"
    );
    assert_eq!(
        normalize_platform_identity_path(r"\\?\UNC\server\share\tool.exe".into()),
        r"\\server\share\tool.exe"
    );
    assert_eq!(
        normalize_platform_identity_path(r"C:\Apps\tool.exe".into()),
        r"C:\Apps\tool.exe"
    );
}

#[test]
fn interpreter_script_args_require_exact_pinnable_script_identity() {
    let dir = std::env::temp_dir().join(format!("snm-tls-script-parse-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("client.py");
    std::fs::write(&script, "print('x')\n").unwrap();
    let expected = canonical_identity_path(&script).unwrap();
    let executable = if cfg!(windows) {
        r"C:\Python312\python.exe"
    } else {
        "/usr/bin/python3"
    };
    let absolute = script.to_string_lossy().into_owned();
    let args = vec![executable.to_string(), absolute.clone()];
    assert_eq!(
        interpreter_script_from_args(&args, executable, None),
        Some(expected.clone())
    );
    let relative = vec![executable.to_string(), "client.py".into()];
    assert_eq!(
        interpreter_script_from_args(&relative, executable, Some(&dir)),
        Some(expected)
    );
    assert_eq!(
        interpreter_script_from_args(&relative, executable, None),
        None
    );
    for inline in ["-m", "-c", "-e", "--eval"] {
        let args = vec![executable.to_string(), inline.into(), "mod".into()];
        assert_eq!(
            interpreter_script_from_args(&args, executable, Some(&dir)),
            None
        );
    }
    let native = if cfg!(windows) {
        r"C:\Apps\tool.exe"
    } else {
        "/usr/bin/tool"
    };
    assert_eq!(
        interpreter_script_from_args(&args, native, Some(&dir)),
        None
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn canonical_identity_path_falls_back_to_the_input_for_missing_files() {
    let missing = std::path::Path::new("/definitely/missing/snm-cov02-identity-path");
    assert_eq!(
        canonical_identity_path(missing),
        Some(missing.to_string_lossy().into_owned())
    );
}
