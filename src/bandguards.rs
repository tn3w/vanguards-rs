use std::collections::HashMap;

use tracing::{debug, info, warn};

use crate::config::BandguardsConfig;
use crate::events::{BandwidthEvent, CircuitEvent, ConnectionEvent};

const CELL_PAYLOAD_SIZE: u64 = 509;
const RELAY_PAYLOAD_SIZE: u64 = CELL_PAYLOAD_SIZE - 11;
const BYTES_PER_KILOBYTE: u64 = 1024;
const BYTES_PER_MEGABYTE: u64 = 1024 * BYTES_PER_KILOBYTE;
const SECONDS_PER_HOUR: f64 = 3600.0;
const MAX_DESTROY_LAG_SECONDS: f64 = 2.0;

#[derive(Debug, Default)]
struct Circuit {
    purpose: String,
    hs_state: String,
    old_purpose: String,
    old_hs_state: String,
    is_directory: bool,
    is_introduction: bool,
    is_built: bool,
    guard: Option<String>,
    created_at: f64,
    guard_closed_at: Option<f64>,
    total_bytes: u64,
    read_bytes: u64,
    accounted_bytes: u64,
}

impl Circuit {
    fn update_purpose(&mut self, event: &CircuitEvent) {
        self.purpose = event.purpose.clone();
        self.hs_state = event.hs_state.clone();
        self.is_directory |= event.purpose.ends_with("_HSDIR");
        self.is_introduction |= event.purpose == "HS_SERVICE_INTRO";
    }

    fn has_dropped_cells(&self) -> bool {
        self.purpose != "CONFLUX_LINKED"
            && self.read_bytes / CELL_PAYLOAD_SIZE
                > self.accounted_bytes / RELAY_PAYLOAD_SIZE
    }

    fn known_tor_bug(&self) -> Option<&'static str> {
        match (self.purpose.as_str(), self.hs_state.as_str()) {
            ("HS_SERVICE_INTRO", "HSSI_ESTABLISHED") => Some("#29699"),
            ("CIRCUIT_PADDING", _)
                if self.old_purpose == "HS_CLIENT_INTRO"
                    && self.old_hs_state == "HSCI_INTRO_SENT" =>
            {
                Some("#40359")
            }
            ("HS_CLIENT_REND", _) | ("HS_CLIENT_INTRO", "HSCI_DONE") => Some("#29927"),
            ("HS_SERVICE_REND", "HSSR_CONNECTING") => Some("#29700"),
            ("PATH_BIAS_TESTING", _) => Some("#29786"),
            _ => None,
        }
    }

    fn exceeded_limit(&self, config: &BandguardsConfig) -> Option<&'static str> {
        let exceeds = |limit: u64| limit > 0 && self.total_bytes > limit;
        let directory_limit =
            u64::from(config.circ_max_hsdesc_kilobytes) * BYTES_PER_KILOBYTE;
        let introduction_limit =
            u64::from(config.circ_max_serv_intro_kilobytes) * BYTES_PER_KILOBYTE;

        if exceeds(config.circ_max_megabytes * BYTES_PER_MEGABYTE) {
            return Some("circ_max_megabytes");
        }
        if self.is_directory && exceeds(directory_limit) {
            return Some("circ_max_hsdesc_kilobytes");
        }
        if self.is_introduction && exceeds(introduction_limit) {
            return Some("circ_max_serv_intro_kilobytes");
        }
        None
    }
}

#[derive(Debug)]
struct Connection {
    id: Option<String>,
    guard: String,
}

#[derive(Debug)]
pub struct Bandguards {
    config: BandguardsConfig,
    circuits: HashMap<String, Circuit>,
    connections: Vec<Connection>,
    no_connections_since: Option<f64>,
    no_circuits_since: Option<f64>,
    network_down_since: Option<f64>,
}

impl Bandguards {
    pub fn new(config: BandguardsConfig, now: f64) -> Self {
        Self {
            config,
            circuits: HashMap::new(),
            connections: Vec::new(),
            no_connections_since: Some(now),
            no_circuits_since: None,
            network_down_since: None,
        }
    }

    pub fn connection_event(&mut self, event: ConnectionEvent, now: f64) {
        if event.status == "CONNECTED" {
            self.connections.push(Connection {
                id: event.id,
                guard: event.guard,
            });
            self.no_connections_since = None;
            return;
        }
        if !event.is_closed() {
            return;
        }

        let position = self
            .connections
            .iter()
            .position(|connection| connection.id == event.id)
            .or_else(|| {
                self.connections.iter().position(|connection| {
                    connection.id.is_none() && connection.guard == event.guard
                })
            });
        let Some(position) = position else {
            return;
        };

        self.connections.remove(position);
        if self.connections.is_empty() {
            self.no_connections_since = Some(now);
        }
        for circuit in self.circuits.values_mut() {
            if circuit.guard.as_ref() == Some(&event.guard) {
                circuit.guard_closed_at = Some(now);
            }
        }
    }

    pub fn circuit_event(&mut self, event: &CircuitEvent, now: f64) {
        if event.is_closed() {
            self.circuit_closed(event, now);
            return;
        }

        let circuit = self
            .circuits
            .entry(event.id.clone())
            .or_insert_with(|| Circuit {
                created_at: event.created_at.unwrap_or(now),
                ..Default::default()
            });
        circuit.update_purpose(event);

        if event.is_built() {
            circuit.is_built = true;
            if event.is_onion_service() && event.purpose != "HS_VANGUARDS" {
                circuit.guard = event.path.first().cloned();
            }
        }
        if event.is_built() || event.status == "EXTENDED" {
            self.no_circuits_since = None;
        }
    }

    fn circuit_closed(&mut self, event: &CircuitEvent, now: f64) {
        let circuit = self.circuits.remove(&event.id);
        if event.status == "FAILED" && self.has_pending_circuits() {
            self.no_circuits_since.get_or_insert(now);
        }

        let Some(Circuit {
            guard: Some(guard),
            guard_closed_at: Some(guard_closed_at),
            ..
        }) = circuit
        else {
            return;
        };
        if event.remote_reason == "CHANNEL_CLOSED"
            && now - guard_closed_at <= MAX_DESTROY_LAG_SECONDS
        {
            info!(
                "The connection to guard {guard} was closed with live circuit {}",
                event.id
            );
        }
    }

    pub fn circuit_changed(&mut self, event: &CircuitEvent) {
        let Some(circuit) = self.circuits.get_mut(&event.id) else {
            return;
        };
        circuit.update_purpose(event);
        circuit.old_purpose = event.old_purpose.clone();
        circuit.old_hs_state = event.old_hs_state.clone();
        if event.status == "PURPOSE_CHANGED" && event.old_purpose == "HS_VANGUARDS" {
            circuit.guard = event.path.first().cloned();
        }
    }

    pub fn should_close(&mut self, event: &BandwidthEvent) -> bool {
        self.no_circuits_since = None;
        let id = &event.circuit_id;
        let Some(circuit) = self.circuits.get_mut(id) else {
            return false;
        };
        circuit.total_bytes += event.read + event.written;
        circuit.read_bytes += event.read;
        circuit.accounted_bytes += event.delivered_read + event.overhead_read;

        if circuit.has_dropped_cells() {
            let state = format!("{} {}", circuit.purpose, circuit.hs_state);
            if let Some(bug) = circuit.known_tor_bug() {
                debug!("Tor bug {bug}: dropped cells on circuit {id} ({state})");
                return true;
            }
            if circuit.is_built {
                warn!(
                    "Possible Tor bug, or possible attack if very frequent: \
                     dropped cells on circuit {id} ({state})"
                );
                return true;
            }
            debug!("Dropped cells on unbuilt circuit {id} ({state})");
        }

        if let Some(limit) = circuit.exceeded_limit(&self.config) {
            warn!(
                "Circuit {id} exceeded {limit} with {} bytes",
                circuit.total_bytes
            );
            return true;
        }
        false
    }

    pub fn aged_circuits(&self, now: f64) -> Vec<String> {
        let max_age = f64::from(self.config.circ_max_age_hours) * SECONDS_PER_HOUR;
        self.circuits
            .iter()
            .filter(|(_, circuit)| max_age > 0.0 && now - circuit.created_at > max_age)
            .map(|(id, _)| id.clone())
            .collect()
    }

    pub fn network_liveness_event(&mut self, status: &str, now: f64) {
        self.network_down_since = (status.to_uppercase() == "DOWN").then_some(now);
    }

    pub fn connectivity_problem(&self, now: f64) -> Option<String> {
        if let Some(since) = self.no_connections_since {
            return outage_seconds(since, now, self.config.conn_max_disconnected_secs)
                .map(|seconds| {
                    format!("Disconnected from the Tor network for {seconds} seconds")
                });
        }

        let since = self
            .no_circuits_since
            .filter(|_| self.has_pending_circuits())?;
        let seconds = outage_seconds(since, now, self.config.circ_max_disconnected_secs)?;
        let network = match self.network_down_since {
            Some(_) => "down",
            None => "up",
        };
        Some(format!(
            "Tor has failed all circuits for {seconds} seconds while the network is \
             {network}"
        ))
    }

    fn has_pending_circuits(&self) -> bool {
        self.circuits.values().any(|circuit| !circuit.is_built)
    }
}

fn outage_seconds(since: f64, now: f64, limit: u32) -> Option<u32> {
    let seconds = (now - since) as u32;
    let is_due = limit > 0 && seconds >= limit && seconds.is_multiple_of(limit);
    is_due.then_some(seconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUARD: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn bandguards(config: BandguardsConfig) -> Bandguards {
        Bandguards::new(config, 0.0)
    }

    fn circuit(line: &str) -> CircuitEvent {
        CircuitEvent::parse(line).unwrap()
    }

    fn transfer(bandguards: &mut Bandguards, read: u64, accounted: u64) -> bool {
        let line = format!(
            "ID=7 READ={} WRITTEN=0 DELIVERED_READ={} DELIVERED_WRITTEN=0 \
             OVERHEAD_READ=0 OVERHEAD_WRITTEN=0",
            read * CELL_PAYLOAD_SIZE,
            accounted * RELAY_PAYLOAD_SIZE
        );
        bandguards.should_close(&BandwidthEvent::parse(&line).unwrap())
    }

    fn with_circuit(config: BandguardsConfig, state: &str) -> Bandguards {
        let mut bandguards = bandguards(config);
        bandguards.circuit_event(&circuit(&format!("7 {state}")), 0.0);
        bandguards
    }

    #[test]
    fn closes_built_circuit_with_dropped_cells() {
        let state =
            format!("BUILT ${GUARD}~a PURPOSE=HS_SERVICE_REND HS_STATE=HSSR_JOINED");
        let mut bandguards = with_circuit(Default::default(), &state);
        assert!(!transfer(&mut bandguards, 10, 10));
        assert!(transfer(&mut bandguards, 1, 0));
    }

    #[test]
    fn tolerates_dropped_cells_on_unbuilt_and_conflux_circuits() {
        for state in ["LAUNCHED PURPOSE=GENERAL", "BUILT PURPOSE=CONFLUX_LINKED"] {
            let mut bandguards = with_circuit(Default::default(), state);
            assert!(!transfer(&mut bandguards, 5, 0));
        }
    }

    #[test]
    fn closes_oversized_descriptor_circuit() {
        let state = "BUILT PURPOSE=HS_SERVICE_HSDIR";
        let mut bandguards = with_circuit(Default::default(), state);
        assert!(!transfer(&mut bandguards, 60, 60));
        assert!(transfer(&mut bandguards, 1, 1));
    }

    #[test]
    fn closes_oversized_introduction_circuit() {
        let config = BandguardsConfig {
            circ_max_serv_intro_kilobytes: 1,
            ..Default::default()
        };
        let mut bandguards = with_circuit(config, "BUILT PURPOSE=HS_SERVICE_INTRO");
        assert!(!transfer(&mut bandguards, 2, 2));
        assert!(transfer(&mut bandguards, 1, 1));
    }

    #[test]
    fn closes_oversized_circuit() {
        let config = BandguardsConfig {
            circ_max_megabytes: 1,
            ..Default::default()
        };
        let mut bandguards = with_circuit(config, "BUILT PURPOSE=GENERAL");
        assert!(!transfer(&mut bandguards, 2000, 2000));
        assert!(transfer(&mut bandguards, 100, 100));
    }

    #[test]
    fn purpose_change_marks_vanguard_circuit_in_use() {
        let mut bandguards =
            with_circuit(Default::default(), "BUILT PURPOSE=HS_VANGUARDS");
        assert_eq!(bandguards.circuits["7"].guard, None);

        bandguards.circuit_changed(&circuit(&format!(
            "7 PURPOSE_CHANGED ${GUARD}~a PURPOSE=HS_SERVICE_HSDIR \
             OLD_PURPOSE=HS_VANGUARDS"
        )));
        assert_eq!(bandguards.circuits["7"].guard.as_deref(), Some(GUARD));
        assert!(bandguards.circuits["7"].is_directory);
    }

    #[test]
    fn finds_old_circuits_and_forgets_closed_ones() {
        let state = "BUILT PURPOSE=GENERAL TIME_CREATED=1970-01-01T00:00:10.0";
        let mut bandguards = with_circuit(Default::default(), state);
        let day = 24.0 * SECONDS_PER_HOUR;
        assert!(bandguards.aged_circuits(day).is_empty());
        assert_eq!(bandguards.aged_circuits(day + 11.0), ["7"]);

        bandguards.circuit_event(&circuit("7 CLOSED PURPOSE=GENERAL"), day);
        assert!(bandguards.circuits.is_empty());
    }

    #[test]
    fn marks_circuits_when_their_guard_connection_closes() {
        let state = format!("BUILT ${GUARD}~a PURPOSE=HS_SERVICE_REND");
        let mut bandguards = with_circuit(Default::default(), &state);
        for line in [
            format!("${GUARD}~a CONNECTED"),
            format!("${GUARD}~a CLOSED REASON=DONE ID=12"),
        ] {
            bandguards.connection_event(ConnectionEvent::parse(&line).unwrap(), 5.0);
        }
        assert_eq!(bandguards.circuits["7"].guard_closed_at, Some(5.0));
        assert_eq!(bandguards.no_connections_since, Some(5.0));
    }

    #[test]
    fn reports_lost_connections_and_failing_circuits() {
        let mut bandguards = with_circuit(Default::default(), "LAUNCHED PURPOSE=GENERAL");
        assert_eq!(bandguards.connectivity_problem(14.0), None);
        assert!(bandguards.connectivity_problem(15.0).is_some());

        let connected = ConnectionEvent::parse(&format!("${GUARD}~a CONNECTED ID=1"));
        bandguards.connection_event(connected.unwrap(), 15.0);
        bandguards.circuit_event(&circuit("8 FAILED PURPOSE=GENERAL"), 20.0);
        bandguards.network_liveness_event("DOWN", 20.0);
        assert!(
            bandguards
                .connectivity_problem(50.0)
                .unwrap()
                .ends_with("down")
        );

        bandguards.circuit_event(&circuit("7 BUILT PURPOSE=GENERAL"), 51.0);
        assert_eq!(bandguards.connectivity_problem(80.0), None);
    }
}
