use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use ipnetwork::IpNetwork;
use rand::seq::IndexedRandom;
use tracing::warn;

use crate::error::{Error, Result};
use crate::events::fingerprint;

const WEIGHT_SCALE: f64 = 10000.0;

#[derive(Debug, Clone, PartialEq)]
pub struct Relay {
    pub fingerprint: String,
    pub nickname: String,
    pub addresses: Vec<IpAddr>,
    pub flags: HashSet<String>,
    pub bandwidth: f64,
}

impl Relay {
    fn parse(line: &str) -> Option<Self> {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [_, nickname, identity, .., address, _, _] = words.as_slice() else {
            return None;
        };
        let identity = STANDARD_NO_PAD.decode(identity).ok()?;

        Some(Self {
            fingerprint: identity.iter().map(|byte| format!("{byte:02X}")).collect(),
            nickname: nickname.to_string(),
            addresses: vec![address.parse().ok()?],
            flags: HashSet::new(),
            bandwidth: 0.0,
        })
    }

    pub fn has_flag(&self, flag: &str) -> bool {
        self.flags.contains(flag)
    }

    fn is_vanguard_candidate(&self) -> bool {
        ["Fast", "Stable", "Valid"]
            .iter()
            .all(|flag| self.has_flag(flag))
            && !self.has_flag("Authority")
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Position {
    Middle,
    Exit,
}

#[derive(Debug, Default)]
pub struct Consensus {
    pub relays: Vec<Relay>,
    weights: HashMap<String, f64>,
}

impl Consensus {
    pub fn parse(document: &str) -> Result<Self> {
        let mut consensus = Self::default();

        for line in document.lines() {
            let (keyword, value) = line.split_once(' ').unwrap_or((line, ""));
            match keyword {
                "r" => {
                    let relay = Relay::parse(line).ok_or_else(|| {
                        Error::Consensus(format!("invalid relay entry: {line}"))
                    })?;
                    consensus.relays.push(relay);
                }
                "bandwidth-weights" => consensus.weights = parse_weights(value),
                _ => {
                    if let Some(relay) = consensus.relays.last_mut() {
                        add_relay_detail(relay, keyword, value);
                    }
                }
            }
        }

        if consensus.relays.is_empty() || consensus.weights.is_empty() {
            return Err(Error::Consensus("no relays or bandwidth weights".into()));
        }
        Ok(consensus)
    }

    pub fn weight(&self, relay: &Relay, position: Position) -> f64 {
        let key = match (position, relay.has_flag("Guard"), relay.has_flag("Exit")) {
            (Position::Middle, true, true) => "Wmd",
            (Position::Middle, false, true) => "Wme",
            (Position::Middle, true, false) => "Wmg",
            (Position::Exit, true, true) => "Wed",
            (Position::Exit, false, true) => "Wee",
            (Position::Exit, true, false) => "Weg",
            (_, false, false) => "Wmm",
        };
        relay.bandwidth * self.weights.get(key).unwrap_or(&0.0) / WEIGHT_SCALE
    }

    pub fn select_vanguards(
        &self,
        count: usize,
        is_allowed: impl Fn(&Relay) -> bool,
    ) -> Result<Vec<&Relay>> {
        let candidates: Vec<(&Relay, f64)> = self
            .relays
            .iter()
            .filter(|relay| relay.is_vanguard_candidate() && is_allowed(relay))
            .map(|relay| (relay, self.weight(relay, Position::Middle)))
            .filter(|(_, weight)| *weight > 0.0)
            .collect();
        if candidates.len() < count {
            return Err(Error::NoNodesRemain);
        }

        let selected = candidates
            .choose_multiple_weighted(&mut rand::rng(), count, |(_, weight)| *weight)
            .map_err(|error| Error::Consensus(error.to_string()))?;
        Ok(selected.map(|(relay, _)| *relay).collect())
    }
}

fn parse_weights(value: &str) -> HashMap<String, f64> {
    value
        .split_whitespace()
        .filter_map(|word| word.split_once('='))
        .filter_map(|(key, weight)| Some((key.to_string(), weight.parse().ok()?)))
        .collect()
}

fn add_relay_detail(relay: &mut Relay, keyword: &str, value: &str) {
    match keyword {
        "a" => {
            if let Ok(address) = value.parse::<SocketAddr>() {
                relay.addresses.push(address.ip());
            }
        }
        "s" => relay.flags = value.split_whitespace().map(String::from).collect(),
        "w" => {
            let bandwidth = parse_weights(value).get("Bandwidth").copied();
            relay.bandwidth = bandwidth.unwrap_or_default();
        }
        _ => {}
    }
}

#[derive(Debug, Default)]
pub struct ExcludeNodes {
    networks: Vec<IpNetwork>,
    fingerprints: HashSet<String>,
    nicknames: HashSet<String>,
    countries: HashSet<String>,
    relay_countries: HashMap<IpAddr, String>,
}

impl ExcludeNodes {
    pub fn parse(exclude_nodes: &str, exclude_unknown: &str) -> Self {
        let mut excluded = Self::default();
        let entries = exclude_nodes.split(',').map(str::trim);
        for entry in entries.filter(|entry| !entry.is_empty()) {
            excluded.add(entry);
        }

        let has_countries = !excluded.countries.is_empty();
        if exclude_unknown == "1" || (exclude_unknown == "auto" && has_countries) {
            excluded.countries.extend(["??".into(), "a1".into()]);
        }
        excluded
    }

    fn add(&mut self, entry: &str) {
        let country = entry
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'));
        if let Some(country) = country {
            self.countries.insert(country.to_lowercase());
            return;
        }

        if entry.contains([':', '.']) {
            match entry.replace(['[', ']'], "").parse() {
                Ok(network) => self.networks.push(network),
                Err(error) => warn!("Cannot honor ExcludeNodes entry {entry}: {error}"),
            }
            return;
        }

        let identity = fingerprint(entry);
        if identity.len() == 40 && identity.chars().all(|c| c.is_ascii_hexdigit()) {
            self.fingerprints.insert(identity);
        } else {
            self.nicknames.insert(entry.to_lowercase());
        }
    }

    pub fn needs_countries(&self) -> bool {
        !self.countries.is_empty()
    }

    pub fn set_relay_countries(&mut self, countries: HashMap<IpAddr, String>) {
        self.relay_countries = countries;
    }

    pub fn contains(&self, relay: &Relay) -> bool {
        self.fingerprints.contains(&relay.fingerprint)
            || self.nicknames.contains(&relay.nickname.to_lowercase())
            || relay
                .addresses
                .iter()
                .any(|address| self.contains_address(*address))
    }

    fn contains_address(&self, address: IpAddr) -> bool {
        let in_network = self
            .networks
            .iter()
            .any(|network| network.contains(address));
        let in_country = self
            .relay_countries
            .get(&address)
            .is_some_and(|country| self.countries.contains(country));
        in_network || in_country
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn consensus(relay_count: u8) -> Consensus {
        let mut document = String::new();
        for index in 1..=relay_count {
            let identity = STANDARD_NO_PAD.encode([index; 20]);
            document += &format!(
                "r relay{index} {identity} 2038-01-01 00:00:00 10.0.0.{index} 9001 0\n\
                 a [2001:db8::{index:x}]:9001\n\
                 s Fast Running Stable Valid\n\
                 w Bandwidth=1000\n"
            );
        }
        document +=
            "bandwidth-weights Wed=0 Wee=10000 Weg=0 Wmd=0 Wme=0 Wmg=4000 Wmm=10000";
        Consensus::parse(&document).unwrap()
    }

    #[test]
    fn parses_relays() {
        let consensus = consensus(3);
        let relay = &consensus.relays[1];
        assert_eq!(relay.fingerprint, "02".repeat(20));
        assert_eq!(relay.addresses[0].to_string(), "10.0.0.2");
        assert_eq!(relay.addresses[1].to_string(), "2001:db8::2");
        assert_eq!(relay.bandwidth, 1000.0);
        assert!(relay.has_flag("Stable"));
    }

    #[test]
    fn parses_relays_with_descriptor_digest() {
        let identity = STANDARD_NO_PAD.encode([1; 20]);
        let line = format!("r a {identity} {identity} 2038-01-01 00:00:00 10.0.0.1 1 0");
        let relay = Relay::parse(&line).unwrap();
        assert_eq!(relay.addresses[0].to_string(), "10.0.0.1");
    }

    #[test]
    fn rejects_document_without_weights() {
        assert!(Consensus::parse("network-status-version 3").is_err());
    }

    #[test]
    fn selects_distinct_weighted_candidates() {
        let mut consensus = consensus(6);
        consensus.relays[0].flags.insert("Exit".into());
        consensus.relays[1].flags.remove("Stable");

        let selected = consensus.select_vanguards(4, |_| true).unwrap();
        let distinct: HashSet<_> = selected.iter().map(|relay| &relay.nickname).collect();

        assert_eq!(distinct.len(), 4);
        assert!(!distinct.contains(&"relay1".to_string()));
        assert!(!distinct.contains(&"relay2".to_string()));
        assert!(consensus.select_vanguards(5, |_| true).is_err());
    }

    #[test]
    fn excludes_by_fingerprint_nickname_and_network() {
        let consensus = consensus(5);
        let excluded = ExcludeNodes::parse(
            &format!(
                "${}~x, RELAY2,10.0.0.3/32,[2001:db8::4]/128",
                "01".repeat(20)
            ),
            "auto",
        );
        let matches: Vec<bool> = consensus
            .relays
            .iter()
            .map(|relay| excluded.contains(relay))
            .collect();
        assert_eq!(matches, [true, true, true, true, false]);
    }

    #[test]
    fn excludes_by_country() {
        let consensus = consensus(3);
        let mut excluded = ExcludeNodes::parse("{US}", "auto");
        assert!(excluded.needs_countries());
        excluded.set_relay_countries(HashMap::from([
            ("10.0.0.1".parse().unwrap(), "us".into()),
            ("10.0.0.2".parse().unwrap(), "??".into()),
            ("10.0.0.3".parse().unwrap(), "de".into()),
        ]));

        assert!(excluded.contains(&consensus.relays[0]));
        assert!(excluded.contains(&consensus.relays[1]));
        assert!(!excluded.contains(&consensus.relays[2]));
    }
}
