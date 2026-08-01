use std::future::pending;
use std::time::Duration;

use protocol::TelemetryEvent;
use tokio::sync::mpsc::Receiver;
use tokio::time::{sleep_until, Instant};

use crate::sink::Sink;

pub const MAX_BATCH_SIZE: usize = 100;
pub const MAX_BATCH_INTERVAL: Duration = Duration::from_secs(1);

pub async fn run<S: Sink>(mut rx: Receiver<TelemetryEvent>, sink: &mut S) {
    let mut batch: Vec<TelemetryEvent> = Vec::with_capacity(MAX_BATCH_SIZE);
    let mut deadline: Option<Instant> = None;

    loop {
        let timer = async {
            match deadline {
                Some(instant) => sleep_until(instant).await,
                None => pending::<()>().await,
            }
        };

        tokio::select! {
            received = rx.recv() => match received {
                Some(event) => {
                    if batch.is_empty() {
                        deadline = Some(Instant::now() + MAX_BATCH_INTERVAL);
                    }
                    batch.push(event);
                    if batch.len() >= MAX_BATCH_SIZE {
                        sink.write_batch(&batch);
                        batch.clear();
                        deadline = None;
                    }
                }
                None => {
                    if !batch.is_empty() {
                        sink.write_batch(&batch);
                    }
                    break;
                }
            },
            _ = timer => {
                if !batch.is_empty() {
                    sink.write_batch(&batch);
                    batch.clear();
                }
                deadline = None;
            }
        }
    }
}
