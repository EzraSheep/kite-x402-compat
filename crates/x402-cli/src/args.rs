//! Flags shared by several commands.

use std::path::PathBuf;
use std::time::Duration;

use clap::Args;
use x402_http::ClientConfig;

use crate::output::Format;

#[derive(Debug, Args)]
pub struct OutputArgs {
    /// Report format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
    /// Write the report to this file instead of stdout.
    #[arg(long, value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Treat warnings as failures (exit 1).
    #[arg(long)]
    pub strict: bool,
}

#[derive(Debug, Args)]
pub struct NetArgs {
    /// Per-request timeout in seconds.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=120))]
    pub timeout: u64,
    /// Allow loopback / private / link-local targets (local development only).
    #[arg(long)]
    pub allow_local: bool,
}

impl NetArgs {
    pub fn client(&self) -> ClientConfig {
        ClientConfig {
            allow_local: self.allow_local,
            timeout: Duration::from_secs(self.timeout),
            ..ClientConfig::default()
        }
    }
}
