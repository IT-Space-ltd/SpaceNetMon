use super::*;

#[test]
fn maintenance_schedule_uses_slow_idle_interval_without_dns_events() {
    let start = Instant::now();
    let mut schedule = MaintenanceSchedule::new(start);
    assert_eq!(schedule.next_due, start + MAINTENANCE_IDLE_INTERVAL);

    let first_tick = schedule.next_due;
    schedule.after_tick(first_tick);
    assert_eq!(schedule.next_due, first_tick + MAINTENANCE_IDLE_INTERVAL);
    assert_eq!(schedule.fast_until, None);
}

#[test]
fn dns_event_bounds_fast_maintenance_burst() {
    let start = Instant::now();
    let event = start + Duration::from_millis(300);
    let mut schedule = MaintenanceSchedule::new(start);
    schedule.dns_event(event);

    let first_fast_tick = event + MAINTENANCE_DNS_INTERVAL;
    assert_eq!(schedule.next_due, first_fast_tick);
    schedule.after_tick(first_fast_tick);
    assert_eq!(
        schedule.next_due,
        first_fast_tick + MAINTENANCE_DNS_INTERVAL
    );
    assert!(schedule.fast_until.is_some());

    let burst_end = event + MAINTENANCE_DNS_BURST;
    schedule.after_tick(burst_end);
    assert_eq!(schedule.fast_until, None);
    assert_eq!(schedule.next_due, burst_end + MAINTENANCE_IDLE_INTERVAL);
}

#[test]
fn later_dns_events_extend_only_the_bounded_fast_burst() {
    let start = Instant::now();
    let mut schedule = MaintenanceSchedule::new(start);
    schedule.dns_event(start);
    let later = start + Duration::from_millis(1_500);
    schedule.dns_event(later);
    assert_eq!(schedule.fast_until, Some(later + MAINTENANCE_DNS_BURST));

    let still_inside = later + MAINTENANCE_DNS_BURST - Duration::from_millis(1);
    schedule.after_tick(still_inside);
    assert_eq!(schedule.next_due, still_inside + MAINTENANCE_DNS_INTERVAL);

    let outside = later + MAINTENANCE_DNS_BURST;
    schedule.after_tick(outside);
    assert_eq!(schedule.fast_until, None);
    assert_eq!(schedule.next_due, outside + MAINTENANCE_IDLE_INTERVAL);
}

#[test]
fn maintenance_wake_reports_an_already_recorded_dns_event() {
    let wake = MaintenanceWake::default();
    let shutdown = Shutdown::new();
    let seen = wake.generation();
    wake.dns_changed();
    assert_eq!(
        wait_for_maintenance(
            &wake,
            seen,
            Instant::now() + Duration::from_secs(30),
            &shutdown,
        ),
        MaintenanceWait::DnsEvent(seen.wrapping_add(1))
    );
}

#[test]
fn maintenance_waiter_observes_dns_notification_while_blocked() {
    let wake = MaintenanceWake::default();
    let shutdown = Shutdown::new();
    let seen = wake.generation();
    let waiter_wake = wake.clone();
    let waiter_shutdown = shutdown.clone();
    let waiter = thread::spawn(move || {
        wait_for_maintenance(
            &waiter_wake,
            seen,
            Instant::now() + Duration::from_secs(30),
            &waiter_shutdown,
        )
    });
    thread::sleep(Duration::from_millis(20));
    wake.dns_changed();
    assert_eq!(
        waiter.join().expect("maintenance waiter panicked"),
        MaintenanceWait::DnsEvent(seen.wrapping_add(1))
    );
}

#[test]
fn maintenance_waiter_observes_shutdown_while_blocked() {
    let wake = MaintenanceWake::default();
    let shutdown = Shutdown::new();
    let seen = wake.generation();
    let waiter_wake = wake.clone();
    let waiter_shutdown = shutdown.clone();
    let waiter = thread::spawn(move || {
        wait_for_maintenance(
            &waiter_wake,
            seen,
            Instant::now() + Duration::from_secs(30),
            &waiter_shutdown,
        )
    });
    thread::sleep(Duration::from_millis(20));
    shutdown.flag.store(true, Ordering::SeqCst);
    wake.notify_shutdown();
    assert_eq!(
        waiter.join().expect("maintenance waiter panicked"),
        MaintenanceWait::Shutdown
    );
}
#[test]
fn shutdown_default_and_unix_admin_lookup_are_explicit() {
    let shutdown = Shutdown::default();
    assert!(!shutdown.flag.load(Ordering::SeqCst));
    #[cfg(unix)]
    {
        let uid = current_uid().expect("Unix tests expose the current uid");
        let _ = unix_user_is_admin(uid);
        assert!(!unix_user_is_admin(u32::MAX));
    }
}

#[test]
fn poisoned_maintenance_wake_state_recovers_and_still_makes_progress() {
    let wake = MaintenanceWake::default();
    let inner = Arc::clone(&wake.inner);
    let poisoned = thread::spawn(move || {
        let _guard = inner.state.lock().unwrap();
        panic!("intentional maintenance-state test poison");
    })
    .join();
    assert!(poisoned.is_err());

    let before = wake.generation();
    wake.dns_changed();
    assert_eq!(wake.generation(), before.wrapping_add(1));

    let shutdown = Shutdown::new();
    assert_eq!(
        wait_for_maintenance(
            &wake,
            wake.generation(),
            Instant::now() + Duration::from_millis(1),
            &shutdown,
        ),
        MaintenanceWait::Timer
    );
}
