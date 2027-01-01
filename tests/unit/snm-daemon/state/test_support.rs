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
