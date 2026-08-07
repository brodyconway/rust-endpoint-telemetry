use std::path::PathBuf;

use clap::{Parser, ValueEnum};

#[derive(Debug, Clone, Parser)]
#[command(name = "endpoint-agent")]
pub struct Cli {
    #[arg(long, value_enum)]
    pub collector: CollectorKind,

    #[arg(long)]
    pub max_events: Option<u64>,

    #[arg(long)]
    pub server_url: String,

    #[arg(long, default_value = "spool")]
    pub spool_dir: PathBuf,

    #[arg(long, default_value_t = 10_000)]
    pub max_spool_batches: usize,

    #[arg(long)]
    pub enrollment_token: Option<String>,

    #[arg(long, default_value = "identity")]
    pub identity_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum CollectorKind {
    Synthetic,
    Ebpf,
}
