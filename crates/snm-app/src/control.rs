use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, LazyLock, Mutex};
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

static FIREWALL_STATE_CHANGE: LazyLock<ChangeSignal> = LazyLock::new(ChangeSignal::new);

/// Process-local wake signal shared by the firewall status and synchronization
/// workers. It carries no policy payload; workers still re-read and compare
/// their exact persistent configuration after waking.
pub fn firewall_state_change_signal() -> &'static ChangeSignal {
    &FIREWALL_STATE_CHANGE
}

pub fn notify_firewall_state_changed() {
    FIREWALL_STATE_CHANGE.notify();
}

/// Lower the calling worker thread on Linux without any new dependency. Linux
/// exposes nice values per thread in its current NPTL implementation; positive
/// nice values do not require privileges. The process-wide POSIX meaning is
/// deliberately not used on platforms where it could lower the interactive UI too.
#[cfg(target_os = "linux")]
pub fn background_worker_priority() -> bool {
    unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 5) == 0 }
}

/// Lower the calling worker thread to macOS Utility quality of service. This
/// pthread API is explicitly thread-local; it is not Grand Central Dispatch and
/// does not change process-wide nice priority. Utility is intentionally less
/// aggressive than Background so collector freshness, firewall-status handling,
/// and synchronization retries are not starved below their existing cadences.
#[cfg(target_os = "macos")]
pub fn background_worker_priority() -> bool {
    unsafe { libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_UTILITY, 0) == 0 }
}

/// Background thread priority is implemented only for Linux per-thread nice
/// semantics and macOS per-thread pthread QoS. Windows, FreeBSD, and other
/// targets keep normal priority rather than risking a process-wide
/// interactive-thread demotion or adding a measurement-only dependency.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn background_worker_priority() -> bool {
    false
}

pub fn background_worker_priority_mechanism() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "linux-per-thread-nice+5"
    }
    #[cfg(target_os = "macos")]
    {
        "macos-pthread-qos-utility"
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        "normal-priority-no-platform-thread-api"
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
    visibility_change: ChangeSignal,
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
            visibility_change: ChangeSignal::new(),
        }
    }

    /// Store the aggregate window visibility state and wake visibility-aware
    /// workers only on an actual transition. Repeated UI event drains must not
    /// become a notification source themselves.
    pub fn set_hidden(&self, hidden: bool) -> bool {
        let changed = self.hidden.swap(hidden, Ordering::Relaxed) != hidden;
        if changed {
            self.visibility_change.notify();
            notify_firewall_state_changed();
        }
        changed
    }

    pub fn visibility_revision(&self) -> u64 {
        self.visibility_change.revision()
    }

    pub fn wait_for_visibility_change(&self, revision: u64, timeout: Option<Duration>) -> bool {
        self.visibility_change.wait_for_change(revision, timeout)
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

    #[test]
    fn hidden_transition_signals_visibility_once() {
        let control = ControlState::new(false, 1000, false, "*".into());
        let revision = control.visibility_revision();
        assert!(!control.set_hidden(false));
        assert_eq!(control.visibility_revision(), revision);
        assert!(control.set_hidden(true));
        assert!(control.wait_for_visibility_change(revision, Some(Duration::ZERO)));
        assert!(!control.set_hidden(true));
    }

    #[test]
    fn priority_mechanism_names_the_platform_contract() {
        #[cfg(target_os = "linux")]
        assert_eq!(
            background_worker_priority_mechanism(),
            "linux-per-thread-nice+5"
        );
        #[cfg(target_os = "macos")]
        assert_eq!(
            background_worker_priority_mechanism(),
            "macos-pthread-qos-utility"
        );
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        assert_eq!(
            background_worker_priority_mechanism(),
            "normal-priority-no-platform-thread-api"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_background_priority_applies_to_the_calling_thread() {
        let main_before = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        let worker = thread::spawn(|| {
            let applied = background_worker_priority();
            let worker_after = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
            (applied, worker_after)
        });
        let (applied, worker_after) = worker.join().expect("priority worker");
        let main_after = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };

        assert!(applied);
        assert_eq!(worker_after, 5);
        assert_eq!(main_after, main_before);
    }
}
