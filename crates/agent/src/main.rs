use std::sync::Arc;
use std::time::Duration;

use clap::Parser;

use agent::cli::{Cli, CollectorKind};
use agent::collector::{Collector, SyntheticCollector};
use agent::identity::Identity;
use agent::pipeline::{self, ForwardConfig};
use agent::sender::HttpConfig;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let cli = Cli::parse();

    let client = reqwest::Client::builder()
        .build()
        .expect("build http client");
    let identity = Arc::new(
        Identity::load_or_enroll(
            &cli.identity_dir,
            &cli.server_url,
            cli.enrollment_token.as_deref(),
            &client,
        )
        .await?,
    );

    let collector = match cli.collector {
        CollectorKind::Synthetic => {
            Collector::Synthetic(SyntheticCollector::new(cli.max_events, identity.agent_id))
        }
        CollectorKind::Ebpf => build_ebpf_collector(cli.max_events, identity.agent_id)?,
    };

    let batch_url = format!("{}/v1/events/batch", cli.server_url.trim_end_matches('/'));
    let config = ForwardConfig {
        spool_dir: cli.spool_dir,
        max_spool_batches: cli.max_spool_batches,
        http: HttpConfig {
            server_url: batch_url,
            request_timeout: Duration::from_secs(30),
            base_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
            idle_poll: Duration::from_millis(250),
        },
    };

    if cli.max_events.is_some() {
        pipeline::run_forwarding(collector, config, identity).await?;
    } else {
        tokio::select! {
            result = pipeline::run_forwarding(collector, config, identity) => result?,
            _ = tokio::signal::ctrl_c() => {}
        }
    }

    Ok(())
}

#[cfg(feature = "ebpf")]
fn build_ebpf_collector(max_events: Option<u64>, agent_id: uuid::Uuid) -> std::io::Result<Collector> {
    use agent::collector::EbpfCollector;
    Ok(Collector::Ebpf(EbpfCollector::new(max_events, agent_id)))
}

#[cfg(not(feature = "ebpf"))]
fn build_ebpf_collector(_max_events: Option<u64>, _agent_id: uuid::Uuid) -> std::io::Result<Collector> {
    Err(std::io::Error::other(
        "agent was built without the `ebpf` feature; rebuild with --features ebpf on Linux",
    ))
}
