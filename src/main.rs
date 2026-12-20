use std::process::ExitCode;

use clap::Parser;
use vanguards_rs::{CliArgs, Config, Result, Vanguards, logger};

#[tokio::main]
async fn main() -> ExitCode {
    match run(CliArgs::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(arguments: CliArgs) -> Result<()> {
    if let Some(path) = &arguments.generate_config {
        std::fs::write(path, Config::default().to_toml()?)?;
        println!("Wrote default config to {}", path.display());
        return Ok(());
    }

    let config = Config::load(&arguments)?;
    logger::init(config.loglevel, config.logfile.as_deref())?;
    Vanguards::from_config(config).await?.run().await
}
