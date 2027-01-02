use super::*;

#[test]
fn learning_state_edges() {
    let mut baseline = Baseline {
        days_observed: 6,
        total_conns: 100,
        ..Baseline::default()
    };
    assert!(baseline.is_learning());
    baseline.days_observed = 7;
    baseline.total_conns = 49;
    assert!(baseline.is_learning());
    baseline.total_conns = 50;
    assert!(!baseline.is_learning());
}

#[test]
fn median_daily_tx_handles_odd_and_even_counts() {
    let mut baseline = Baseline {
        tx_daily: vec![30, 10, 21],
        ..Baseline::default()
    };
    assert_eq!(baseline.median_daily_tx(), Some(21.0));
    baseline.tx_daily.push(40);
    assert_eq!(baseline.median_daily_tx(), Some(25.5));
}
