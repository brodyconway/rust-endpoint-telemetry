use protocol::TelemetryEvent;
use tokio::sync::mpsc::Sender;
use uuid::Uuid;

pub struct EbpfCollector {
    agent_id: Uuid,
    max_events: Option<u64>,
}

impl EbpfCollector {
    pub fn new(max_events: Option<u64>, agent_id: Uuid) -> Self {
        Self { agent_id, max_events }
    }

    pub async fn run(self, _tx: Sender<TelemetryEvent>) {
        let _ = (self.agent_id, self.max_events);
    }
}
