use std::collections::HashMap;

pub const LEARNING_MIN_DAYS: u32 = 7;
pub const LEARNING_MIN_CONNECTIONS: u32 = 50;

#[derive(Clone, Debug, Default)]
pub struct Baseline {
    pub days_observed: u32,
    pub total_conns: u32,
    pub host_counts: HashMap<String, u32>,
    pub port_counts: HashMap<u16, u32>,
    pub asn_counts: HashMap<String, u32>,
    pub country_counts: HashMap<String, u32>,
    pub hour_counts: [f32; 24],
    pub tx_daily: Vec<u64>,
}

impl Baseline {
    pub fn is_learning(&self) -> bool {
        self.days_observed < LEARNING_MIN_DAYS || self.total_conns < LEARNING_MIN_CONNECTIONS
    }

    pub fn learning_summary(&self) -> String {
        format!(
            "Learning: {} of {} days and {} of {} connections",
            self.days_observed.min(LEARNING_MIN_DAYS),
            LEARNING_MIN_DAYS,
            self.total_conns.min(LEARNING_MIN_CONNECTIONS),
            LEARNING_MIN_CONNECTIONS
        )
    }

    pub fn median_daily_tx(&self) -> Option<f64> {
        self.median_daily_tx_x2().map(|value| value as f64 / 2.0)
    }

    pub(crate) fn median_daily_tx_x2(&self) -> Option<u128> {
        if self.tx_daily.is_empty() {
            return None;
        }
        let mut values = self.tx_daily.clone();
        values.sort_unstable();
        let middle = values.len() / 2;
        if values.len() % 2 == 1 {
            Some(u128::from(values[middle]) * 2)
        } else {
            Some(u128::from(values[middle - 1]) + u128::from(values[middle]))
        }
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/scorecard/baseline.rs"]
mod tests;
