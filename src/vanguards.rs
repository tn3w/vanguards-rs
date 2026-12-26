use std::collections::HashSet;
use std::io::{BufReader, ErrorKind};
use std::path::Path;

use rand::RngExt;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use tracing::debug;

use crate::config::VanguardsConfig;
use crate::error::{Error, Result};
use crate::node_selection::{Consensus, ExcludeNodes};
use crate::rendguard::RendGuard;
use crate::unix_now;

const SECONDS_PER_HOUR: f64 = 3600.0;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimeBoundVanguard {
    #[serde(rename = "idhex")]
    pub id: String,
    pub expires_at: f64,
}

#[derive(Debug, Clone, Copy)]
pub struct LayerParams {
    pub pool_size: usize,
    pub min_lifetime_hours: u32,
    pub max_lifetime_hours: u32,
}

impl LayerParams {
    pub fn layer2(config: &VanguardsConfig) -> Self {
        Self {
            pool_size: config.num_layer2_guards.into(),
            min_lifetime_hours: config.min_layer2_lifetime_hours,
            max_lifetime_hours: config.max_layer2_lifetime_hours,
        }
    }

    pub fn layer3(config: &VanguardsConfig) -> Self {
        Self {
            pool_size: config.num_layer3_guards.into(),
            min_lifetime_hours: config.min_layer3_lifetime_hours,
            max_lifetime_hours: config.max_layer3_lifetime_hours,
        }
    }

    fn select_lifetime(&self) -> f64 {
        let range = f64::from(self.min_lifetime_hours)..=self.max_lifetime_hours.into();
        let mut random = rand::rng();
        let hours = random
            .random_range(range.clone())
            .max(random.random_range(range));
        hours * SECONDS_PER_HOUR
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct VanguardSet {
    vanguards: Vec<TimeBoundVanguard>,
}

impl VanguardSet {
    pub fn ids(&self) -> Vec<&str> {
        self.vanguards
            .iter()
            .map(|vanguard| vanguard.id.as_str())
            .collect()
    }

    fn next_expiry(&self) -> Option<f64> {
        self.vanguards
            .iter()
            .map(|vanguard| vanguard.expires_at)
            .min_by(f64::total_cmp)
    }

    fn remove_expired(&mut self, now: f64) {
        self.retain("expired", |vanguard| vanguard.expires_at > now);
    }

    fn remove_unlisted(&mut self, listed: &HashSet<&str>) {
        self.retain("unlisted", |vanguard| listed.contains(vanguard.id.as_str()));
    }

    fn retain(&mut self, reason: &str, keep: impl Fn(&TimeBoundVanguard) -> bool) {
        self.vanguards.retain(|vanguard| {
            let is_kept = keep(vanguard);
            if !is_kept {
                debug!("Removing {reason} vanguard {}", vanguard.id);
            }
            is_kept
        });
    }

    fn replenish(
        &mut self,
        consensus: &Consensus,
        listed: &HashSet<&str>,
        params: LayerParams,
        now: f64,
    ) -> Result<()> {
        self.vanguards.truncate(params.pool_size);
        let deficit = params.pool_size - self.vanguards.len();
        let used = self.ids();
        let relays = consensus.select_vanguards(deficit, |relay| {
            let id = relay.fingerprint.as_str();
            listed.contains(id) && !used.contains(&id)
        })?;

        self.vanguards
            .extend(relays.into_iter().map(|relay| TimeBoundVanguard {
                id: relay.fingerprint.clone(),
                expires_at: now + params.select_lifetime(),
            }));
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct VanguardState {
    pub layer2: VanguardSet,
    pub layer3: VanguardSet,
    pub rendguard: RendGuard,
}

impl VanguardState {
    pub fn load(path: &Path) -> Result<Self> {
        let file = match std::fs::File::open(path) {
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            result => result?,
        };
        serde_pickle::from_reader(BufReader::new(file), Default::default())
            .map_err(|error| Error::State(format!("{}: {error}", path.display())))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty());
        let mut file = NamedTempFile::new_in(directory.unwrap_or(Path::new(".")))?;
        serde_pickle::to_writer(&mut file, self, Default::default())
            .map_err(|error| Error::State(error.to_string()))?;
        file.persist(path).map_err(|error| Error::Io(error.error))?;
        Ok(())
    }

    pub fn next_expiry(&self) -> Option<f64> {
        [self.layer2.next_expiry(), self.layer3.next_expiry()]
            .into_iter()
            .flatten()
            .min_by(f64::total_cmp)
    }

    pub fn update_vanguards(
        &mut self,
        consensus: &Consensus,
        excluded: &ExcludeNodes,
        config: &VanguardsConfig,
    ) -> Result<()> {
        let now = unix_now();
        let listed: HashSet<&str> = consensus
            .relays
            .iter()
            .filter(|relay| !excluded.contains(relay))
            .map(|relay| relay.fingerprint.as_str())
            .collect();

        let layers = [
            (&mut self.layer2, LayerParams::layer2(config)),
            (&mut self.layer3, LayerParams::layer3(config)),
        ];
        for (vanguards, params) in layers {
            vanguards.remove_expired(now);
            vanguards.remove_unlisted(&listed);
            vanguards.replenish(consensus, &listed, params, now)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_selection::tests::consensus;

    fn updated_state(consensus: &Consensus) -> VanguardState {
        let mut state = VanguardState::default();
        state
            .update_vanguards(consensus, &ExcludeNodes::default(), &Default::default())
            .unwrap();
        state
    }

    #[test]
    fn fills_both_layers_and_then_stays_stable() {
        let consensus = consensus(20);
        let mut state = updated_state(&consensus);
        assert_eq!(state.layer2.ids().len(), 4);
        assert_eq!(state.layer3.ids().len(), 8);

        let previous = state.clone();
        state
            .update_vanguards(&consensus, &ExcludeNodes::default(), &Default::default())
            .unwrap();
        assert_eq!(state, previous);
    }

    #[test]
    fn replaces_only_expired_vanguards() {
        let consensus = consensus(20);
        let mut state = updated_state(&consensus);
        let kept = state.layer2.vanguards[1..].to_vec();
        state.layer2.vanguards[0].expires_at = 1.0;
        assert_eq!(state.next_expiry(), Some(1.0));

        state
            .update_vanguards(&consensus, &ExcludeNodes::default(), &Default::default())
            .unwrap();
        assert_eq!(state.layer2.vanguards[..3], kept);
        assert_eq!(state.layer2.ids().len(), 4);
        assert!(state.next_expiry().unwrap() > unix_now());
    }

    #[test]
    fn replaces_unlisted_and_excluded_vanguards() {
        let mut consensus = consensus(20);
        let mut state = updated_state(&consensus);
        let unlisted = state.layer2.ids()[0].to_string();
        let excluded = state.layer2.ids()[1].to_string();
        consensus
            .relays
            .retain(|relay| relay.fingerprint != unlisted);

        state
            .update_vanguards(
                &consensus,
                &ExcludeNodes::parse(&excluded, "auto"),
                &Default::default(),
            )
            .unwrap();

        for layer in [&state.layer2, &state.layer3] {
            assert!(!layer.ids().contains(&unlisted.as_str()));
            assert!(!layer.ids().contains(&excluded.as_str()));
        }
        assert_eq!(state.layer2.ids().len(), 4);
    }

    #[test]
    fn empty_layer3_pool_leaves_layer3_unused() {
        let config = VanguardsConfig {
            num_layer3_guards: 0,
            ..Default::default()
        };
        let mut state = VanguardState::default();
        state
            .update_vanguards(&consensus(5), &ExcludeNodes::default(), &config)
            .unwrap();
        assert!(state.layer3.ids().is_empty());
    }

    #[test]
    fn lifetimes_stay_in_range_and_favor_longer_values() {
        let params = LayerParams::layer3(&VanguardsConfig::default());
        let lifetimes: Vec<f64> = (0..5000).map(|_| params.select_lifetime()).collect();
        let average = lifetimes.iter().sum::<f64>() / 5000.0 / SECONDS_PER_HOUR;

        let range = SECONDS_PER_HOUR..=48.0 * SECONDS_PER_HOUR;
        assert!(lifetimes.iter().all(|lifetime| range.contains(lifetime)));
        assert!((average - 32.3).abs() < 1.5);
    }

    #[test]
    fn state_survives_restart_with_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vanguards.state");
        assert_eq!(
            VanguardState::load(&path).unwrap(),
            VanguardState::default()
        );

        let state = updated_state(&consensus(20));
        state.save(&path).unwrap();
        assert_eq!(VanguardState::load(&path).unwrap(), state);
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn corrupt_state_is_not_replaced_silently() {
        let file = NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "corrupt").unwrap();
        assert!(VanguardState::load(file.path()).is_err());
    }
}
