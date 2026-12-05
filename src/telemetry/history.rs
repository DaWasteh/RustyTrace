/// Fixed-capacity ring buffer series for oscilloscope & sparkline charts.
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingSeries {
    capacity: usize,
    data: VecDeque<f32>,
}

impl RingSeries {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(8);
        Self {
            capacity: cap,
            data: VecDeque::with_capacity(cap),
        }
    }

    pub fn push(&mut self, value: f32) {
        let clean = if value.is_finite() { value } else { 0.0 };
        if self.data.len() >= self.capacity {
            self.data.pop_front();
        }
        self.data.push_back(clean);
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn latest(&self) -> f32 {
        self.data.back().copied().unwrap_or(0.0)
    }

    pub fn max(&self) -> f32 {
        self.data
            .iter()
            .copied()
            .fold(0.0f32, |acc, v| acc.max(v))
    }

    pub fn avg(&self) -> f32 {
        if self.data.is_empty() {
            return 0.0;
        }
        self.data.iter().sum::<f32>() / self.data.len() as f32
    }

    pub fn as_vec(&self) -> Vec<f32> {
        self.data.iter().copied().collect()
    }

    pub fn iter(&self) -> impl Iterator<Item = f32> + '_ {
        self.data.iter().copied()
    }

    pub fn clear(&mut self) {
        self.data.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ring_series_eviction_and_stats() {
        let mut r = RingSeries::new(8);
        for i in 0..12 {
            r.push(i as f32);
        }
        assert_eq!(r.len(), 8);
        assert_eq!(r.latest(), 11.0);
        assert_eq!(r.max(), 11.0);
        assert_eq!(r.as_vec().first().copied(), Some(4.0));
    }

    #[test]
    fn test_ring_series_sanitizes_nan() {
        let mut r = RingSeries::new(8);
        r.push(f32::NAN);
        r.push(f32::INFINITY);
        assert_eq!(r.latest(), 0.0);
        assert_eq!(r.max(), 0.0);
    }
}
