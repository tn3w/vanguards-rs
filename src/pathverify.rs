use std::collections::{HashMap, HashSet};

use crate::config::VanguardsConfig;
use crate::events::{CircuitEvent, ConnectionEvent, fingerprint};

const NON_ONION_PURPOSES: [&str; 3] =
    ["CIRCUIT_PADDING", "MEASURE_TIMEOUT", "PATH_BIAS_TESTING"];

#[derive(Debug)]
pub struct PathVerify {
    connections: HashMap<String, usize>,
    used_guards: HashSet<String>,
    layer2: HashSet<String>,
    layer3: HashSet<String>,
    layer1_size: usize,
    layer2_size: usize,
    layer3_size: usize,
    is_lite: bool,
}

impl PathVerify {
    pub fn full(config: &VanguardsConfig) -> Self {
        Self::new(
            config.num_layer1_guards,
            config.num_layer2_guards,
            config.num_layer3_guards,
        )
    }

    pub fn lite() -> Self {
        Self {
            is_lite: true,
            ..Self::new(1, 4, 0)
        }
    }

    fn new(layer1_size: u8, layer2_size: u8, layer3_size: u8) -> Self {
        Self {
            connections: HashMap::new(),
            used_guards: HashSet::new(),
            layer2: HashSet::new(),
            layer3: HashSet::new(),
            layer1_size: layer1_size.into(),
            layer2_size: layer2_size.into(),
            layer3_size: layer3_size.into(),
            is_lite: false,
        }
    }

    pub fn set_layer(&mut self, option: &str, relays: &str) {
        let relays = relays
            .split(',')
            .filter(|relay| !relay.is_empty())
            .map(fingerprint)
            .collect();
        match option {
            "HSLayer2Nodes" => self.layer2 = relays,
            "HSLayer3Nodes" => self.layer3 = relays,
            _ => {}
        }
    }

    pub fn guard_event(&mut self, content: &str) {
        if !self.is_lite {
            return;
        }
        let mut words = content.split_whitespace().skip(1);
        let (Some(relay), Some(status)) = (words.next(), words.next()) else {
            return;
        };
        match status {
            "GOOD_L2" => self.layer2.insert(fingerprint(relay)),
            "BAD_L2" => self.layer2.remove(&fingerprint(relay)),
            _ => false,
        };
    }

    pub fn connection_event(&mut self, event: &ConnectionEvent) {
        if event.status == "CONNECTED" {
            *self.connections.entry(event.guard.clone()).or_default() += 1;
            return;
        }
        if !event.is_closed() {
            return;
        }
        if let Some(count) = self.connections.get_mut(&event.guard) {
            *count -= 1;
            if *count == 0 {
                self.connections.remove(&event.guard);
                self.used_guards.remove(&event.guard);
            }
        }
    }

    pub fn circuit_problems(&mut self, event: &CircuitEvent) -> Vec<String> {
        if !event.is_onion_service() || !event.is_built() {
            return Vec::new();
        }

        let mut problems = self.path_problems(event);
        let hops = event.path.len();
        if let Some(expected) = self.expected_hops(event).filter(|hops_| *hops_ != hops) {
            problems.push(format!(
                "Circuit {} has {hops} hops instead of {expected} for {} {}",
                event.id, event.purpose, event.hs_state
            ));
        }

        self.used_guards.extend(event.path.first().cloned());
        if self.layer1_size > 0 && self.used_guards.len() > self.layer1_size {
            problems.push(format!(
                "Circuits use more than {} guards: {:?}",
                self.layer1_size, self.used_guards
            ));
        }
        for (number, layer, size) in [
            (2, &self.layer2, self.layer2_size),
            (3, &self.layer3, self.layer3_size),
        ] {
            if layer.len() != size {
                problems.push(format!(
                    "Layer {number} has {} guards instead of {size}",
                    layer.len()
                ));
            }
        }
        problems
    }

    pub fn purpose_problems(&self, event: &CircuitEvent) -> Vec<String> {
        let was_onion_service = event.old_purpose.starts_with("HS_");
        let is_onion_service = event.is_onion_service();
        if !was_onion_service && !is_onion_service {
            return Vec::new();
        }

        let mut problems = self.path_problems(event);
        let is_expected = was_onion_service == is_onion_service
            || event.old_purpose.is_empty()
            || NON_ONION_PURPOSES.contains(&event.purpose.as_str());
        if !is_expected {
            problems.push(format!(
                "Circuit {} changed from {} to {}",
                event.id, event.old_purpose, event.purpose
            ));
        }
        problems
    }

    fn path_problems(&self, event: &CircuitEvent) -> Vec<String> {
        let mut problems = Vec::new();
        let mut check = |hop: usize, is_known: &dyn Fn(&String) -> bool| {
            if let Some(relay) = event.path.get(hop).filter(|relay| !is_known(relay)) {
                let layer = hop + 1;
                problems.push(format!(
                    "Circuit {} uses {relay}, which is not a layer {layer} guard",
                    event.id
                ));
            }
        };

        check(0, &|relay| self.connections.contains_key(relay));
        check(1, &|relay| self.layer2.contains(relay));
        if self.layer3_size > 0 {
            check(2, &|relay| self.layer3.contains(relay));
        }
        problems
    }

    fn expected_hops(&self, event: &CircuitEvent) -> Option<usize> {
        let is_retried = matches!(
            (event.purpose.as_str(), event.hs_state.as_str()),
            ("HS_SERVICE_HSDIR", "HSSI_CONNECTING")
                | ("HS_CLIENT_INTRO", "HSCI_CONNECTING")
        );
        if is_retried {
            return None;
        }

        let (full, lite) = match event.purpose.as_str() {
            "HS_VANGUARDS" | "HS_CLIENT_REND" => (4, 3),
            "HS_CLIENT_HSDIR" | "HS_CLIENT_INTRO" | "HS_SERVICE_REND" => (5, 4),
            "HS_SERVICE_HSDIR" | "HS_SERVICE_INTRO" => (4, 4),
            _ => return None,
        };
        Some(if self.layer3_size > 0 { full } else { lite })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay(digit: char) -> String {
        digit.to_string().repeat(40)
    }

    fn verifier() -> PathVerify {
        let mut verifier = PathVerify::new(1, 1, 1);
        verifier.set_layer("HSLayer2Nodes", &relay('B'));
        verifier.set_layer("HSLayer3Nodes", &format!("${}", relay('C')));
        let connection = format!("${}~a CONNECTED ID=1", relay('A'));
        verifier.connection_event(&ConnectionEvent::parse(&connection).unwrap());
        verifier
    }

    fn event(status: &str, hops: &str, fields: &str) -> CircuitEvent {
        let path: Vec<String> = hops
            .chars()
            .map(|digit| format!("${}~x", relay(digit)))
            .collect();
        CircuitEvent::parse(&format!("7 {status} {} {fields}", path.join(","))).unwrap()
    }

    #[test]
    fn accepts_path_through_vanguards() {
        let event = event("BUILT", "ABCD", "PURPOSE=HS_VANGUARDS");
        assert!(verifier().circuit_problems(&event).is_empty());
    }

    #[test]
    fn reports_wrong_relays_and_length() {
        let event = event("BUILT", "DEF", "PURPOSE=HS_VANGUARDS");
        assert_eq!(verifier().circuit_problems(&event).len(), 4);
    }

    #[test]
    fn ignores_regular_and_unfinished_circuits() {
        for (status, purpose) in [("BUILT", "GENERAL"), ("EXTENDED", "HS_VANGUARDS")] {
            let event = event(status, "DEF", &format!("PURPOSE={purpose}"));
            assert!(verifier().circuit_problems(&event).is_empty());
        }
    }

    #[test]
    fn reports_unexpected_purpose_change() {
        let problems = |purpose, old_purpose| {
            let fields = format!("PURPOSE={purpose} OLD_PURPOSE={old_purpose}");
            let event = event("PURPOSE_CHANGED", "ABCD", &fields);
            verifier().purpose_problems(&event).len()
        };
        assert_eq!(problems("HS_SERVICE_REND", "GENERAL"), 1);
        assert_eq!(problems("GENERAL", "HS_VANGUARDS"), 1);
        assert_eq!(problems("CIRCUIT_PADDING", "HS_CLIENT_INTRO"), 0);
        assert_eq!(problems("HS_SERVICE_INTRO", "HS_VANGUARDS"), 0);
    }

    #[test]
    fn follows_vanguards_lite_guard_events() {
        let mut verifier = PathVerify::lite();
        verifier.guard_event(&format!("ENTRY ${}~b GOOD_L2", relay('B')));
        assert!(verifier.layer2.contains(&relay('B')));
        verifier.guard_event(&format!("ENTRY ${}~b BAD_L2", relay('B')));
        assert!(verifier.layer2.is_empty());
    }

    #[test]
    fn ignores_lite_guard_events_with_pinned_vanguards() {
        let mut verifier = verifier();
        verifier.guard_event(&format!("ENTRY ${}~d GOOD_L2", relay('D')));
        assert_eq!(verifier.layer2, HashSet::from([relay('B')]));
    }
}
