use clap::Parser;

use agent::cli::{Cli, CollectorKind};
use agent::collector::{Collector, SyntheticCollector};
use agent::pipeline;
use agent::sink::StdoutSink;

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    let collector = match cli.collector {
        CollectorKind::Synthetic => {
            Collector::Synthetic(SyntheticCollector::new(cli.max_events))
        }
    };

    let mut sink = StdoutSink;
    let pipeline = pipeline::run(collector, &mut sink);

    if cli.max_events.is_some() {
        pipeline.await;
    } else {
        tokio::select! {
            _ = pipeline => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
}
