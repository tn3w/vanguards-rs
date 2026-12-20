#![doc = include_str!("../README.md")]

pub mod bandguards;
pub mod cbtverify;
pub mod config;
pub mod control;
pub mod error;
pub mod events;
pub mod logger;
pub mod logguard;
pub mod node_selection;
pub mod pathverify;
pub mod rendguard;
pub mod tor;
pub mod vanguards;

pub use config::{CliArgs, Config, LogLevel};
pub use control::Vanguards;
pub use error::{Error, Result};

pub(crate) fn unix_now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
