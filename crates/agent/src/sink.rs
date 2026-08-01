use std::sync::Arc;

use protocol::TelemetryEvent;
use tokio::sync::Notify;

use crate::spool::Spool;

pub trait Sink {
    fn write_batch(&mut self, events: &[TelemetryEvent]);
}

pub struct StdoutSink;

impl Sink for StdoutSink {
    fn write_batch(&mut self, events: &[TelemetryEvent]) {
        let line = serde_json::to_string(events).expect("serialize batch");
        println!("{line}");
    }
}

pub struct SpoolSink {
    spool: Arc<Spool>,
    notify: Arc<Notify>,
}

impl SpoolSink {
    pub fn new(spool: Arc<Spool>, notify: Arc<Notify>) -> Self {
        Self { spool, notify }
    }
}

impl Sink for SpoolSink {
    fn write_batch(&mut self, events: &[TelemetryEvent]) {
        let bytes = serde_json::to_vec(events).expect("serialize batch");
        if let Err(error) = self.spool.write(&bytes) {
            eprintln!("spool write failed: {error}");
            return;
        }
        self.notify.notify_one();
    }
}
