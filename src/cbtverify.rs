use std::collections::HashMap;

use tracing::debug;

use crate::events::{CircuitEvent, keywords};

#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct TimeoutCount {
    pub launched: u32,
    pub timeouts: u32,
}

impl TimeoutCount {
    pub fn rate(&self) -> f64 {
        f64::from(self.timeouts) / f64::from(self.launched.max(1))
    }
}

#[derive(Debug, Default)]
pub struct TimeoutStats {
    onion_service_by_id: HashMap<String, bool>,
    is_paused: bool,
    pub all: TimeoutCount,
    pub onion_service: TimeoutCount,
}

impl TimeoutStats {
    pub fn circuit_event(&mut self, event: &CircuitEvent) {
        if self.is_paused {
            return;
        }

        if event.status == "LAUNCHED" {
            let is_onion_service = event.is_onion_service();
            self.onion_service_by_id
                .insert(event.id.clone(), is_onion_service);
            self.count(is_onion_service, |count| count.launched += 1);
            return;
        }

        let is_timeout = event.reason == "TIMEOUT";
        let is_aborted = event.is_closed() && event.purpose != "MEASURE_TIMEOUT";
        if event.status != "BUILT" && !is_timeout && !is_aborted {
            return;
        }

        let Some(is_onion_service) = self.onion_service_by_id.remove(&event.id) else {
            return;
        };
        if is_timeout {
            self.count(is_onion_service, |count| count.timeouts += 1);
        } else if is_aborted {
            self.count(is_onion_service, |count| count.launched -= 1);
        }
    }

    fn count(&mut self, is_onion_service: bool, update: impl Fn(&mut TimeoutCount)) {
        update(&mut self.all);
        if is_onion_service {
            update(&mut self.onion_service);
        }
    }

    pub fn timeout_event(&mut self, content: &str) {
        debug!(
            "Timeout rate: Tor {}, measured {:.4}, onion services {:.4}",
            keywords(content).get("TIMEOUT_RATE").unwrap_or(&"unknown"),
            self.all.rate(),
            self.onion_service.rate()
        );
        match content.split_whitespace().next() {
            Some("COMPUTED") => self.is_paused = false,
            Some("RESET") => {
                *self = Self {
                    is_paused: true,
                    ..Default::default()
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send(stats: &mut TimeoutStats, line: &str) {
        stats.circuit_event(&CircuitEvent::parse(line).unwrap());
    }

    #[test]
    fn measures_timeout_rates() {
        let mut stats = TimeoutStats::default();
        send(&mut stats, "1 LAUNCHED PURPOSE=GENERAL");
        send(&mut stats, "2 LAUNCHED PURPOSE=HS_SERVICE_REND");
        send(&mut stats, "3 LAUNCHED PURPOSE=GENERAL");
        send(&mut stats, "1 BUILT PURPOSE=GENERAL");
        send(
            &mut stats,
            "2 FAILED PURPOSE=HS_SERVICE_REND REASON=TIMEOUT",
        );
        send(&mut stats, "3 CLOSED PURPOSE=GENERAL REASON=REQUESTED");
        send(&mut stats, "1 CLOSED PURPOSE=GENERAL REASON=FINISHED");

        assert_eq!(stats.all.rate(), 0.5);
        assert_eq!(stats.onion_service.rate(), 1.0);
        assert!(stats.onion_service_by_id.is_empty());
    }

    #[test]
    fn pauses_between_reset_and_computed() {
        let mut stats = TimeoutStats::default();
        send(&mut stats, "1 LAUNCHED PURPOSE=GENERAL");
        stats.timeout_event("RESET TOTAL_TIMES=0 TIMEOUT_RATE=0.0");
        send(&mut stats, "2 LAUNCHED PURPOSE=GENERAL");
        assert_eq!(stats.all, TimeoutCount::default());

        stats.timeout_event("COMPUTED TOTAL_TIMES=100 TIMEOUT_RATE=0.2");
        send(&mut stats, "3 LAUNCHED PURPOSE=GENERAL");
        assert_eq!(stats.all.launched, 1);
    }
}
