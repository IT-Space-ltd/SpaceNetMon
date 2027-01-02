use super::*;

pub(crate) static STATE_ENV_TEST_LOCK: Mutex<()> = Mutex::new(());

pub(crate) struct StateDirTestGuard {
    previous: Option<std::ffi::OsString>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl StateDirTestGuard {
    pub(crate) fn set(dir: &std::path::Path) -> Self {
        let lock = STATE_ENV_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = std::env::var_os("SNM_DAEMON_STATE_DIR");
        unsafe { std::env::set_var("SNM_DAEMON_STATE_DIR", dir) };
        Self {
            previous,
            _lock: lock,
        }
    }
}

impl Drop for StateDirTestGuard {
    fn drop(&mut self) {
        if let Some(previous) = &self.previous {
            unsafe { std::env::set_var("SNM_DAEMON_STATE_DIR", previous) };
        } else {
            unsafe { std::env::remove_var("SNM_DAEMON_STATE_DIR") };
        }
    }
}

pub(crate) fn isolated_state_dir(test_name: &str) -> (StateDirTestGuard, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "snm-daemon-state-{test_name}-{}-{}",
        std::process::id(),
        now_unix_ms()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    (StateDirTestGuard::set(&dir), dir)
}

#[cfg(unix)]
pub(crate) fn first_private_ipv4_interface() -> Option<(String, std::net::Ipv4Addr)> {
    let mut head = std::ptr::null_mut::<libc::ifaddrs>();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return None;
    }
    let mut found = None;
    let mut current = head;
    while !current.is_null() {
        let ifa = unsafe { &*current };
        if !ifa.ifa_name.is_null()
            && !ifa.ifa_addr.is_null()
            && unsafe { (*ifa.ifa_addr).sa_family } as i32 == libc::AF_INET
        {
            let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
            let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            if snm_core::tls_lan_proxy_ip_is_private(std::net::IpAddr::V4(ip)) {
                let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
                    .to_string_lossy()
                    .into_owned();
                found = Some((name, ip));
                break;
            }
        }
        current = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(head) };
    found
}

pub(crate) fn unused_tcp_udp_port() -> Option<u16> {
    for _ in 0..32 {
        let udp = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).ok()?;
        let port = udp.local_addr().ok()?.port();
        if std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_ok() {
            return Some(port);
        }
    }
    None
}
