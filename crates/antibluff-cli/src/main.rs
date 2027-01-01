mod bench;
mod cli;
mod doctor;
mod dotenv;
mod output;
mod rules;
mod scan;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Commands};
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("Error: {err:?}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<u8> {
    // Load `.env` before Clap parses arguments so `env = "..."` attributes and settings pick up `.env` values
    let loaded_env_file = dotenv::preload_dotenv();

    let cli = Cli::parse();
    if let Some(ref custom_env) = cli.env_file {
        dotenv::load_dotenv_file(custom_env)?;
    }

    let filter = if cli.verbose { "info" } else { "warn" };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter)),
        )
        .with_writer(std::io::stderr)
        .init();

    match cli.command {
        Commands::Doctor => {
            doctor::run_doctor(loaded_env_file.as_deref())?;
            Ok(0)
        }
        Commands::Rules => {
            rules::run_rules()?;
            Ok(0)
        }
        Commands::BenchCorpus { action } => {
            bench::run_bench(action).await?;
            Ok(0)
        }
        Commands::Scan(args) => scan::run_scan(*args).await,
    }
}
