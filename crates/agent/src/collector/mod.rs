pub mod kernel_event;
pub mod synthetic;

#[cfg(feature = "ebpf")]
pub mod ebpf;

use protocol::TelemetryEvent;
use tokio::sync::mpsc::Sender;

pub use synthetic::SyntheticCollector;

#[cfg(feature = "ebpf")]
pub use ebpf::EbpfCollector;

pub enum Collector {
    Synthetic(SyntheticCollector),
    #[cfg(feature = "ebpf")]
    Ebpf(EbpfCollector),
}

impl Collector {
    pub async fn run(self, tx: Sender<TelemetryEvent>) {
        match self {
            Collector::Synthetic(collector) => collector.run(tx).await,
            #[cfg(feature = "ebpf")]
            Collector::Ebpf(collector) => collector.run(tx).await,
        }
    }
}
