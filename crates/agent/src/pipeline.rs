use tokio::sync::mpsc;

use crate::batcher;
use crate::collector::Collector;
use crate::sink::Sink;

pub const CHANNEL_CAPACITY: usize = 4096;

pub async fn run<S: Sink>(collector: Collector, sink: &mut S) {
    let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
    let producer = tokio::spawn(async move {
        collector.run(tx).await;
    });
    batcher::run(rx, sink).await;
    let _ = producer.await;
}
