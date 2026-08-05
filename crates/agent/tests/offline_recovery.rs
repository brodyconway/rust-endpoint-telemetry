use std::collections::BTreeSet;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use agent::collector::{Collector, SyntheticCollector};
use agent::identity::Identity;
use agent::sender::{HttpConfig, HttpSender};
use agent::sink::SigningSink;
use agent::spool::Spool;
use agent::{batcher, pipeline};
use protocol::TelemetryEvent;
use tempfile::tempdir;
use tokio::sync::{mpsc, Notify};
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const EVENT_COUNT: u64 = 1000;

async fn spool_all_events(spool: Arc<Spool>, identity: Arc<Identity>, agent_id: Uuid) {
    let collector = Collector::Synthetic(SyntheticCollector::new(Some(EVENT_COUNT), agent_id));
    let (tx, rx) = mpsc::channel(pipeline::CHANNEL_CAPACITY);
    let producer = tokio::spawn(async move { collector.run(tx).await });
    let mut sink = SigningSink::new(identity, spool, Arc::new(Notify::new()));
    batcher::run(rx, &mut sink).await;
    producer.await.unwrap();
}

async fn collected_events(server: &MockServer) -> Vec<TelemetryEvent> {
    let requests = server.received_requests().await.unwrap();
    let mut events = Vec::new();
    for request in &requests {
        let raw = zstd::decode_all(request.body.as_slice()).unwrap();
        let batch: Vec<TelemetryEvent> = serde_json::from_slice(&raw).unwrap();
        events.extend(batch);
    }
    events
}

#[tokio::test]
async fn spooled_events_survive_server_downtime_and_arrive_exactly_once() {
    let dir = tempdir().unwrap();
    let agent_id = Uuid::new_v4();
    let identity = Arc::new(Identity::generate(agent_id));

    {
        let spool = Arc::new(Spool::open(dir.path(), 10_000).unwrap());
        spool_all_events(spool.clone(), identity.clone(), agent_id).await;
        assert!(!spool.is_empty().unwrap(), "batches should persist while server is down");
    }

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/events/batch"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let spool = Arc::new(Spool::open(dir.path(), 10_000).unwrap());
    let sender = HttpSender::new(
        HttpConfig {
            server_url: format!("{}/v1/events/batch", server.uri()),
            request_timeout: Duration::from_secs(5),
            base_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(5),
            idle_poll: Duration::from_millis(10),
        },
        spool.clone(),
        Arc::new(Notify::new()),
        Arc::new(AtomicBool::new(true)),
    );
    sender.run().await.unwrap();

    assert!(spool.is_empty().unwrap(), "spool should be drained after recovery");

    let events = collected_events(&server).await;
    assert_eq!(events.len() as u64, EVENT_COUNT, "every event delivered exactly once");

    let sequences: BTreeSet<u64> = events.iter().map(|event| event.sequence_number).collect();
    assert_eq!(sequences.len() as u64, EVENT_COUNT, "no duplicate sequence numbers");
    assert_eq!(*sequences.iter().next().unwrap(), 0);
    assert_eq!(*sequences.iter().next_back().unwrap(), EVENT_COUNT - 1);
}
