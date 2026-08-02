use std::sync::Arc;

use protocol::TelemetryEvent;
use tokio::sync::Notify;
use uuid::Uuid;

use crate::identity::Identity;
use crate::signed_batch::SignedBatch;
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

pub struct SigningSink {
    identity: Arc<Identity>,
    spool: Arc<Spool>,
    notify: Arc<Notify>,
}

impl SigningSink {
    pub fn new(identity: Arc<Identity>, spool: Arc<Spool>, notify: Arc<Notify>) -> Self {
        Self {
            identity,
            spool,
            notify,
        }
    }
}

impl Sink for SigningSink {
    fn write_batch(&mut self, events: &[TelemetryEvent]) {
        let json = serde_json::to_vec(events).expect("serialize batch");
        let body = match zstd::encode_all(json.as_slice(), 0) {
            Ok(body) => body,
            Err(error) => {
                eprintln!("batch compression failed: {error}");
                return;
            }
        };
        let signature = self.identity.sign(&body);
        let batch = SignedBatch {
            agent_id: self.identity.agent_id,
            batch_id: Uuid::new_v4(),
            signature,
            body,
        };
        if let Err(error) = self.spool.write(&batch.encode()) {
            eprintln!("spool write failed: {error}");
            return;
        }
        self.notify.notify_one();
    }
}
