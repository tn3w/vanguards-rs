use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("Tor control error: {0}")]
    Control(#[from] stem_rs::Error),

    #[error("state file error: {0}")]
    State(String),

    #[error("consensus unavailable: {0}")]
    Consensus(String),

    #[error("too few eligible relays to fill a guard layer")]
    NoNodesRemain,
}

pub type Result<T> = std::result::Result<T, Error>;
