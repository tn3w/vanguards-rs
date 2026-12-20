use std::path::{Path, PathBuf};

use clap::{Parser, ValueEnum};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

const DEFAULT_CONFIG_FILE: &str = "vanguards.conf";

#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Debug,
    Info,
    #[default]
    Notice,
    #[value(alias = "warning")]
    Warn,
    #[value(alias = "err")]
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VanguardsConfig {
    pub num_layer1_guards: u8,
    pub num_layer2_guards: u8,
    pub num_layer3_guards: u8,
    pub layer1_lifetime_days: u16,
    pub min_layer2_lifetime_hours: u32,
    pub max_layer2_lifetime_hours: u32,
    pub min_layer3_lifetime_hours: u32,
    pub max_layer3_lifetime_hours: u32,
}

impl Default for VanguardsConfig {
    fn default() -> Self {
        Self {
            num_layer1_guards: 2,
            num_layer2_guards: 4,
            num_layer3_guards: 8,
            layer1_lifetime_days: 0,
            min_layer2_lifetime_hours: 24,
            max_layer2_lifetime_hours: 24 * 12,
            min_layer3_lifetime_hours: 1,
            max_layer3_lifetime_hours: 48,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BandguardsConfig {
    pub circ_max_megabytes: u64,
    pub circ_max_age_hours: u32,
    pub circ_max_hsdesc_kilobytes: u32,
    pub circ_max_serv_intro_kilobytes: u32,
    pub circ_max_disconnected_secs: u32,
    pub conn_max_disconnected_secs: u32,
}

impl Default for BandguardsConfig {
    fn default() -> Self {
        Self {
            circ_max_megabytes: 0,
            circ_max_age_hours: 24,
            circ_max_hsdesc_kilobytes: 30,
            circ_max_serv_intro_kilobytes: 0,
            circ_max_disconnected_secs: 30,
            conn_max_disconnected_secs: 15,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RendguardConfig {
    pub use_global_start_count: u32,
    pub use_scale_at_count: u32,
    pub use_relay_start_count: u32,
    pub use_max_use_to_bw_ratio: f64,
    pub use_max_consensus_weight_churn: f64,
    pub close_circuits_on_overuse: bool,
}

impl Default for RendguardConfig {
    fn default() -> Self {
        Self {
            use_global_start_count: 1000,
            use_scale_at_count: 20000,
            use_relay_start_count: 100,
            use_max_use_to_bw_ratio: 5.0,
            use_max_consensus_weight_churn: 1.0,
            close_circuits_on_overuse: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogguardConfig {
    pub protocol_warns: bool,
    pub dump_limit: usize,
    pub dump_level: LogLevel,
}

impl Default for LogguardConfig {
    fn default() -> Self {
        Self {
            protocol_warns: true,
            dump_limit: 25,
            dump_level: LogLevel::Notice,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub control_ip: String,
    pub control_port: Option<u16>,
    pub control_socket: Option<PathBuf>,
    pub control_pass: Option<String>,
    pub state_file: PathBuf,
    pub loglevel: LogLevel,
    pub logfile: Option<String>,
    pub retry_limit: Option<u32>,
    pub one_shot_vanguards: bool,
    pub close_circuits: bool,
    pub enable_vanguards: bool,
    pub enable_bandguards: bool,
    pub enable_rendguard: bool,
    pub enable_logguard: bool,
    pub enable_cbtverify: bool,
    pub enable_pathverify: bool,
    pub vanguards: VanguardsConfig,
    pub bandguards: BandguardsConfig,
    pub rendguard: RendguardConfig,
    pub logguard: LogguardConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            control_ip: "127.0.0.1".into(),
            control_port: None,
            control_socket: None,
            control_pass: None,
            state_file: "vanguards.state".into(),
            loglevel: LogLevel::default(),
            logfile: None,
            retry_limit: None,
            one_shot_vanguards: false,
            close_circuits: true,
            enable_vanguards: true,
            enable_bandguards: true,
            enable_rendguard: true,
            enable_logguard: true,
            enable_cbtverify: false,
            enable_pathverify: false,
            vanguards: VanguardsConfig::default(),
            bandguards: BandguardsConfig::default(),
            rendguard: RendguardConfig::default(),
            logguard: LogguardConfig::default(),
        }
    }
}

impl Config {
    pub fn load(arguments: &CliArgs) -> Result<Self> {
        let default_file = Path::new(DEFAULT_CONFIG_FILE);
        let mut config = match &arguments.config_file {
            Some(path) => Self::from_file(path)?,
            None if default_file.exists() => Self::from_file(default_file)?,
            None => Self::default(),
        };

        arguments.apply_to(&mut config);
        config.validate()?;
        Ok(config)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path).map_err(|error| {
            Error::Config(format!("cannot read {}: {error}", path.display()))
        })?;
        toml::from_str(&content).map_err(|error| Error::Config(error.to_string()))
    }

    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|error| Error::Config(error.to_string()))
    }

    pub fn validate(&self) -> Result<()> {
        let vanguards = &self.vanguards;
        let rules = [
            (
                vanguards.num_layer2_guards > 0,
                "num_layer2_guards must be positive",
            ),
            (
                vanguards.min_layer2_lifetime_hours
                    <= vanguards.max_layer2_lifetime_hours,
                "min_layer2_lifetime_hours must be <= max_layer2_lifetime_hours",
            ),
            (
                vanguards.min_layer3_lifetime_hours
                    <= vanguards.max_layer3_lifetime_hours,
                "min_layer3_lifetime_hours must be <= max_layer3_lifetime_hours",
            ),
            (
                self.rendguard.use_max_use_to_bw_ratio > 0.0,
                "use_max_use_to_bw_ratio must be positive",
            ),
            (
                self.rendguard.use_max_consensus_weight_churn >= 0.0,
                "use_max_consensus_weight_churn must not be negative",
            ),
            (
                self.enable_vanguards || !self.one_shot_vanguards,
                "one_shot_vanguards requires enable_vanguards",
            ),
        ];

        match rules.iter().find(|(is_valid, _)| !is_valid) {
            Some((_, message)) => Err(Error::Config(message.to_string())),
            None => Ok(()),
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "vanguards-rs",
    version,
    about = "Enhanced security for Tor onion services"
)]
pub struct CliArgs {
    #[arg(long = "state", env = "VANGUARDS_STATE")]
    pub state_file: Option<PathBuf>,

    #[arg(long = "generate_config")]
    pub generate_config: Option<PathBuf>,

    #[arg(long, ignore_case = true)]
    pub loglevel: Option<LogLevel>,

    #[arg(long)]
    pub logfile: Option<String>,

    #[arg(long = "config", env = "VANGUARDS_CONFIG")]
    pub config_file: Option<PathBuf>,

    #[arg(long)]
    pub control_ip: Option<String>,

    #[arg(long)]
    pub control_port: Option<u16>,

    #[arg(long)]
    pub control_socket: Option<PathBuf>,

    #[arg(long)]
    pub control_pass: Option<String>,

    #[arg(long)]
    pub retry_limit: Option<u32>,

    #[arg(long)]
    pub one_shot_vanguards: bool,

    #[arg(long)]
    pub disable_vanguards: bool,

    #[arg(long)]
    pub disable_bandguards: bool,

    #[arg(long)]
    pub disable_rendguard: bool,

    #[arg(long)]
    pub disable_logguard: bool,

    #[arg(long)]
    pub enable_cbtverify: bool,

    #[arg(long)]
    pub enable_pathverify: bool,
}

impl CliArgs {
    fn apply_to(&self, config: &mut Config) {
        if let Some(state_file) = &self.state_file {
            config.state_file = state_file.clone();
        }
        if let Some(control_ip) = &self.control_ip {
            config.control_ip = control_ip.clone();
        }
        config.loglevel = self.loglevel.unwrap_or(config.loglevel);
        config.logfile = self.logfile.clone().or(config.logfile.take());
        config.control_port = self.control_port.or(config.control_port);
        config.control_socket =
            self.control_socket.clone().or(config.control_socket.take());
        config.control_pass = self.control_pass.clone().or(config.control_pass.take());
        config.retry_limit = self.retry_limit.or(config.retry_limit);

        config.one_shot_vanguards |= self.one_shot_vanguards;
        config.enable_vanguards &= !self.disable_vanguards;
        config.enable_bandguards &= !self.disable_bandguards;
        config.enable_rendguard &= !self.disable_rendguard;
        config.enable_logguard &= !self.disable_logguard;
        config.enable_cbtverify |= self.enable_cbtverify;
        config.enable_pathverify |= self.enable_pathverify;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_survives_toml_round_trip() {
        let config = Config::default();
        assert_eq!(
            toml::from_str::<Config>(&config.to_toml().unwrap()).unwrap(),
            config
        );
    }

    #[test]
    fn partial_file_keeps_other_defaults() {
        let config: Config =
            toml::from_str("[vanguards]\nnum_layer2_guards = 6").unwrap();
        assert_eq!(config.vanguards.num_layer2_guards, 6);
        assert_eq!(config.vanguards.num_layer3_guards, 8);
        assert!(config.enable_bandguards);
    }

    #[test]
    fn command_line_overrides_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vanguards.conf");
        std::fs::write(&path, "loglevel = \"warn\"\ncontrol_port = 1").unwrap();

        let arguments = CliArgs::parse_from([
            "vanguards-rs",
            "--config",
            path.to_str().unwrap(),
            "--loglevel",
            "DEBUG",
            "--disable-rendguard",
        ]);
        let config = Config::load(&arguments).unwrap();

        assert_eq!(config.loglevel, LogLevel::Debug);
        assert_eq!(config.control_port, Some(1));
        assert!(!config.enable_rendguard);
    }

    #[test]
    fn missing_explicit_config_is_an_error() {
        let arguments =
            CliArgs::parse_from(["vanguards-rs", "--config", "/does/not/exist"]);
        assert!(Config::load(&arguments).is_err());
    }

    #[test]
    fn inverted_lifetimes_are_rejected() {
        let mut config = Config::default();
        config.vanguards.min_layer3_lifetime_hours = 100;
        assert!(config.validate().is_err());
    }
}
