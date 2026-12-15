// SPDX-License-Identifier: MPL-2.0

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Cap datagram work per source and across the entire listener.
pub(crate) struct ResponseBudget {
    epoch: Instant,
    used: usize,
    sources: HashMap<IpAddr, usize>,
}

impl Default for ResponseBudget {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            used: 0,
            sources: HashMap::new(),
        }
    }
}

impl ResponseBudget {
    pub(crate) fn allow(&mut self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    fn allow_at(&mut self, ip: IpAddr, now: Instant) -> bool {
        if now.duration_since(self.epoch) >= Duration::from_secs(1) {
            self.epoch = now;
            self.used = 0;
            self.sources.clear();
        }
        if self.used >= 512 || self.sources.get(&ip).copied().unwrap_or(0) >= 32 {
            return false;
        }
        self.used += 1;
        *self.sources.entry(ip).or_default() += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_budget_replenishes_with_elapsed_time() {
        let mut budget = ResponseBudget::default();
        let time = budget.epoch;
        let loopback = "127.0.0.1".parse().unwrap();
        for _ in 0..32 {
            assert!(budget.allow_at(loopback, time));
        }
        assert!(!budget.allow_at(loopback, time));
        assert!(budget.allow_at(loopback, time + Duration::from_secs(1)));
    }
}
