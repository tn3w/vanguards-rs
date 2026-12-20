use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::config::RendguardConfig;
use crate::events::CircuitEvent;
use crate::node_selection::{Consensus, Position, Relay};

const NOT_IN_CONSENSUS: &str = "NOT_IN_CONSENSUS";

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RendUseCount {
    pub used: f64,
    pub weight: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RendGuard {
    pub use_counts: HashMap<String, RendUseCount>,
    pub total_use_counts: f64,
}

impl RendGuard {
    pub fn is_overused(
        &mut self,
        event: &CircuitEvent,
        config: &RendguardConfig,
    ) -> bool {
        let is_new_rendezvous = event.status == "BUILT"
            && event.purpose == "HS_SERVICE_REND"
            && event.hs_state == "HSSR_CONNECTING";
        match event.path.last() {
            Some(relay) if is_new_rendezvous => self.count_use(relay, config),
            _ => false,
        }
    }

    fn count_use(&mut self, relay: &str, config: &RendguardConfig) -> bool {
        let key = if self.use_counts.contains_key(relay) {
            relay
        } else {
            NOT_IN_CONSENSUS
        };
        let count = self.use_counts.entry(key.into()).or_default();
        count.used += 1.0;
        self.total_use_counts += 1.0;

        let usage = count.used / self.total_use_counts;
        let is_overused = self.total_use_counts >= config.use_global_start_count.into()
            && count.used >= config.use_relay_start_count.into()
            && usage > count.weight * config.use_max_use_to_bw_ratio;
        if is_overused {
            warn!(
                "Possible rendezvous point overuse attack: {relay} has {:.2}% of \
                 uses but {:.2}% of consensus weight",
                usage * 100.0,
                count.weight * 100.0
            );
        }
        is_overused
    }

    pub fn update(&mut self, consensus: &Consensus, config: &RendguardConfig) {
        let scale = if self.total_use_counts >= config.use_scale_at_count.into() {
            0.5
        } else {
            1.0
        };
        let mut weights = rendezvous_weights(consensus);
        weights.insert(
            NOT_IN_CONSENSUS.into(),
            config.use_max_consensus_weight_churn / 100.0,
        );

        let previous = std::mem::take(&mut self.use_counts);
        self.use_counts = weights
            .into_iter()
            .map(|(relay, weight)| {
                let used = previous.get(&relay).map_or(0.0, |count| count.used);
                let used = used * scale;
                (relay, RendUseCount { used, weight })
            })
            .collect();
        self.total_use_counts = self.use_counts.values().map(|count| count.used).sum();
    }
}

fn rendezvous_weights(consensus: &Consensus) -> HashMap<String, f64> {
    let position = |relay: &Relay| {
        if relay.has_flag("Exit") {
            Position::Exit
        } else {
            Position::Middle
        }
    };
    let weight = |relay: &Relay, position| {
        if is_rendezvous_candidate(relay) {
            consensus.weight(relay, position)
        } else {
            0.0
        }
    };
    let middle_total: f64 = consensus
        .relays
        .iter()
        .map(|relay| weight(relay, Position::Middle))
        .sum();
    let exit_total: f64 = consensus
        .relays
        .iter()
        .filter(|relay| relay.has_flag("Exit"))
        .map(|relay| weight(relay, Position::Exit))
        .sum();

    consensus
        .relays
        .iter()
        .map(|relay| {
            let position = position(relay);
            let total = match position {
                Position::Exit => exit_total,
                Position::Middle => middle_total,
            };
            let share = weight(relay, position) / total.max(f64::MIN_POSITIVE);
            (relay.fingerprint.clone(), share)
        })
        .collect()
}

fn is_rendezvous_candidate(relay: &Relay) -> bool {
    relay.has_flag("Fast")
        && relay.has_flag("Valid")
        && !relay.has_flag("Authority")
        && !relay.has_flag("MiddleOnly")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_selection::tests::consensus;

    fn rendezvous(relay: &str) -> CircuitEvent {
        let line = format!(
            "7 BUILT ${}~guard,${relay}~point PURPOSE=HS_SERVICE_REND \
             HS_STATE=HSSR_CONNECTING",
            "F".repeat(40)
        );
        CircuitEvent::parse(&line).unwrap()
    }

    fn config() -> RendguardConfig {
        RendguardConfig {
            use_global_start_count: 10,
            use_relay_start_count: 5,
            ..Default::default()
        }
    }

    #[test]
    fn detects_overuse_of_one_relay() {
        let mut rendguard = RendGuard::default();
        rendguard.update(&consensus(50), &config());
        let event = rendezvous(&"01".repeat(20));

        let results: Vec<bool> = (0..10)
            .map(|_| rendguard.is_overused(&event, &config()))
            .collect();
        assert_eq!(results.iter().position(|overused| *overused), Some(9));
    }

    #[test]
    fn accepts_even_use() {
        let mut rendguard = RendGuard::default();
        rendguard.update(&consensus(50), &config());
        for _ in 0..20 {
            for relay in 1..=50 {
                let event = rendezvous(&format!("{relay:02X}").repeat(20));
                assert!(!rendguard.is_overused(&event, &config()));
            }
        }
    }

    #[test]
    fn counts_only_built_service_rendezvous() {
        let mut rendguard = RendGuard::default();
        for (status, hs_state) in
            [("EXTENDED", "HSSR_CONNECTING"), ("BUILT", "HSSR_JOINED")]
        {
            let mut event = rendezvous(&"01".repeat(20));
            event.status = status.into();
            event.hs_state = hs_state.into();
            rendguard.is_overused(&event, &config());
        }
        assert_eq!(rendguard.total_use_counts, 0.0);
    }

    #[test]
    fn relays_outside_consensus_share_one_count() {
        let mut rendguard = RendGuard::default();
        rendguard.update(&consensus(2), &config());
        rendguard.is_overused(&rendezvous(&"A".repeat(40)), &config());
        rendguard.is_overused(&rendezvous(&"B".repeat(40)), &config());
        assert_eq!(rendguard.use_counts[NOT_IN_CONSENSUS].used, 2.0);
    }

    #[test]
    fn scales_counts_at_limit() {
        let config = RendguardConfig {
            use_scale_at_count: 10,
            ..config()
        };
        let mut rendguard = RendGuard::default();
        rendguard.update(&consensus(2), &config);
        for _ in 0..10 {
            rendguard.is_overused(&rendezvous(&"01".repeat(20)), &config);
        }
        rendguard.update(&consensus(2), &config);
        assert_eq!(rendguard.total_use_counts, 5.0);
    }
}
