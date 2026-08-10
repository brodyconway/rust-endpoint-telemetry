use std::path::PathBuf;

use clap::{Parser, ValueEnum};

#[derive(Debug, Clone, Parser)]
#[command(name = "endpoint-agent")]
pub struct Cli {
    #[arg(long, value_enum, env = "AGENT_COLLECTOR")]
    pub collector: CollectorKind,

    #[arg(long, env = "AGENT_MAX_EVENTS")]
    pub max_events: Option<u64>,

    #[arg(long, env = "AGENT_SERVER_URL")]
    pub server_url: String,

    #[arg(long, default_value = "spool", env = "AGENT_SPOOL_DIR")]
    pub spool_dir: PathBuf,

    #[arg(long, default_value_t = 10_000, env = "AGENT_MAX_SPOOL_BATCHES")]
    pub max_spool_batches: usize,

    #[arg(long, env = "AGENT_ENROLLMENT_TOKEN", hide_env_values = true)]
    pub enrollment_token: Option<String>,

    #[arg(long, default_value = "identity", env = "AGENT_IDENTITY_DIR")]
    pub identity_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum CollectorKind {
    Synthetic,
    Ebpf,
}
