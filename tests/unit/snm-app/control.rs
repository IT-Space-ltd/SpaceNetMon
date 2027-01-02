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
        background_worker_priority();
        unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) }
    });
    let worker_after = worker.join().expect("priority worker");
    let main_after = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };

    assert_eq!(worker_after, 5);
    assert_eq!(main_after, main_before);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_macos_qos_hook_is_a_noop() {
    let main_before = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
    let worker = thread::spawn(|| {
        set_background_qos(WorkerQosClass::Utility);
        set_background_qos(WorkerQosClass::Background);
        unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) }
    });
    let worker_after = worker.join().expect("QoS no-op worker");
    let main_after = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };

    assert_eq!(worker_after, main_before);
    assert_eq!(main_after, main_before);
}

#[test]
fn change_signal_new_increments_and_reports_revision() {
    let signal = ChangeSignal::new();
    assert_eq!(signal.revision(), 0);
    signal.notify();
    assert_eq!(signal.revision(), 1);
}
