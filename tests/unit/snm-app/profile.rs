use super::{add_micros, micros_since, start, unix_millis};

#[test]
fn disabled_clock_has_zero_cost_output() {
    assert!(start(false).is_none());
    assert_eq!(micros_since(None), 0);
    let mut total = 7;
    add_micros(&mut total, None);
    assert_eq!(total, 7);
}

#[test]
fn enabled_clock_reports_nonnegative_microseconds() {
    let started = start(true);
    assert!(started.is_some());
    let elapsed = micros_since(started);
    let mut total = 0;
    add_micros(&mut total, started);
    assert!(total >= elapsed);
}

#[test]
fn unix_millis_is_nonzero_epoch_time() {
    assert!(unix_millis() > 0);
}
