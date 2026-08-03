use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::sync::{mpsc, Notify};

use crate::batcher;
use crate::collector::Collector;
use crate::identity::Identity;
use crate::sender::{HttpConfig, HttpSender};
use crate::sink::{Sink, SigningSink};
use crate::spool::Spool;

pub const CHANNEL_CAPACITY: usize = 4096;

pub async fn run<S: Sink>(collector: Collector, sink: &mut S) {
    let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
    let producer = tokio::spawn(async move {
        collector.run(tx).await;
    });
    batcher::run(rx, sink).await;
    let _ = producer.await;
}

#[derive(Debug, Clone)]
pub struct ForwardConfig {
    pub spool_dir: PathBuf,
    pub max_spool_batches: usize,
    pub http: HttpConfig,
}

pub async fn run_forwarding(
    collector: Collector,
    config: ForwardConfig,
    identity: Arc<Identity>,
) -> io::Result<()> {
    let spool = Arc::new(Spool::open(&config.spool_dir, config.max_spool_batches)?);
    let notify = Arc::new(Notify::new());
    let writer_done = Arc::new(AtomicBool::new(false));

    let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
    let producer = tokio::spawn(async move {
        collector.run(tx).await;
    });

    let sender = HttpSender::new(
        config.http,
        spool.clone(),
        notify.clone(),
        writer_done.clone(),
    );
    let sender_task = tokio::spawn(sender.run());

    let mut sink = SigningSink::new(identity, spool, notify.clone());
    batcher::run(rx, &mut sink).await;

    writer_done.store(true, Ordering::SeqCst);
    notify.notify_one();

    let _ = producer.await;
    sender_task.await.map_err(io::Error::other)?
}
