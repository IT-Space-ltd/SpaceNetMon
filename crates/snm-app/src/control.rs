use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::Duration;

pub fn spawn_named<F, T>(name: &str, worker: F) -> thread::JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(worker)
        .unwrap_or_else(|error| panic!("cannot start {name} worker thread: {error}"))
}

pub struct ChangeSignal {
    revision: AtomicU64,
    wake: Mutex<()>,
    condvar: Condvar,
}

impl ChangeSignal {
    pub fn new() -> Self {
        Self {
            revision: AtomicU64::new(0),
            wake: Mutex::new(()),
            condvar: Condvar::new(),
        }
    }

    pub fn notify(&self) {
        self.revision.fetch_add(1, Ordering::Relaxed);
        let _guard = self
            .wake
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.condvar.notify_all();
    }

    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Relaxed)
    }

    pub fn wait_for_change(&self, revision: u64, timeout: Option<Duration>) -> bool {
        let mut guard = self
            .wake
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while self.revision() == revision {
            if let Some(timeout) = timeout {
                if timeout.is_zero() {
                    return false;
                }
                let (next_guard, result) = self
                    .condvar
                    .wait_timeout(guard, timeout)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard = next_guard;
                if result.timed_out() && self.revision() == revision {
                    return false;
                }
            } else {
                guard = self
                    .condvar
                    .wait(guard)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        }
        true
    }
}

impl Default for ChangeSignal {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ControlState {
    pub paused: AtomicBool,
    pub show_listen: AtomicBool,
    pub interval_ms: AtomicU64,
    pub capture_enabled: AtomicBool,
    pub interface: Mutex<String>,
    pub hidden: AtomicBool,
    capture_change: ChangeSignal,
}

impl ControlState {
    pub fn new(
        show_listen: bool,
        interval_ms: u64,
        capture_enabled: bool,
        interface: String,
    ) -> Self {
        Self {
            paused: AtomicBool::new(false),
            show_listen: AtomicBool::new(show_listen),
            interval_ms: AtomicU64::new(interval_ms),
            capture_enabled: AtomicBool::new(capture_enabled),
            interface: Mutex::new(interface),
            hidden: AtomicBool::new(false),
            capture_change: ChangeSignal::new(),
        }
    }

    pub fn notify_capture_changed(&self) {
        self.capture_change.notify();
    }

    pub fn capture_revision(&self) -> u64 {
        self.capture_change.revision()
    }

    pub fn wait_for_capture_change(&self, revision: u64, timeout: Option<Duration>) -> bool {
        self.capture_change.wait_for_change(revision, timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn capture_wait_times_out_and_wakes_on_change() {
        let control = Arc::new(ControlState::new(false, 1000, false, "*".into()));
        let revision = control.capture_revision();
        assert!(!control.wait_for_capture_change(revision, Some(Duration::from_millis(10))));

        let waiter = {
            let control = Arc::clone(&control);
            thread::spawn(move || control.wait_for_capture_change(revision, None))
        };
        thread::sleep(Duration::from_millis(20));
        control.notify_capture_changed();
        assert!(waiter.join().expect("capture waiter"));
    }
}
