pub mod synthetic;

use protocol::TelemetryEvent;
use tokio::sync::mpsc::Sender;

pub use synthetic::SyntheticCollector;

pub enum Collector {
    Synthetic(SyntheticCollector),
}

impl Collector {
    pub async fn run(self, tx: Sender<TelemetryEvent>) {
        match self {
            Collector::Synthetic(collector) => collector.run(tx).await,
        }
    }
}
