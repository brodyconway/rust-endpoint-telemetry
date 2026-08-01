use std::time::Duration;

use clap::Parser;

use agent::cli::{Cli, CollectorKind};
use agent::collector::{Collector, SyntheticCollector};
use agent::pipeline::{self, ForwardConfig};
use agent::sender::HttpConfig;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let cli = Cli::parse();

    let collector = match cli.collector {
        CollectorKind::Synthetic => Collector::Synthetic(SyntheticCollector::new(cli.max_events)),
    };

    let config = ForwardConfig {
        spool_dir: cli.spool_dir,
        max_spool_batches: cli.max_spool_batches,
        http: HttpConfig {
            server_url: cli.server_url,
            request_timeout: Duration::from_secs(30),
            base_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
            idle_poll: Duration::from_millis(250),
        },
    };

    if cli.max_events.is_some() {
        pipeline::run_forwarding(collector, config).await?;
    } else {
        tokio::select! {
            result = pipeline::run_forwarding(collector, config) => result?,
            _ = tokio::signal::ctrl_c() => {}
        }
    }

    Ok(())
}
