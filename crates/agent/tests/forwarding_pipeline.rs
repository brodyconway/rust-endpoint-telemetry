use std::time::Duration;

use agent::collector::{Collector, SyntheticCollector};
use agent::pipeline::{self, ForwardConfig};
use agent::sender::HttpConfig;
use agent::spool::Spool;
use protocol::TelemetryEvent;
use tempfile::tempdir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn forwards_synthetic_events_end_to_end_without_gaps() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/events"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    let collector = Collector::Synthetic(SyntheticCollector::new(Some(250)));
    let config = ForwardConfig {
        spool_dir: dir.path().to_path_buf(),
        max_spool_batches: 10_000,
        http: HttpConfig {
            server_url: format!("{}/v1/events", server.uri()),
            request_timeout: Duration::from_secs(5),
            base_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(5),
            idle_poll: Duration::from_millis(10),
        },
    };

    pipeline::run_forwarding(collector, config).await.unwrap();

    let spool = Spool::open(dir.path(), 10_000).unwrap();
    assert!(spool.is_empty().unwrap(), "spool should be drained on exit");

    let requests = server.received_requests().await.unwrap();
    let mut events: Vec<TelemetryEvent> = Vec::new();
    for request in &requests {
        let batch: Vec<TelemetryEvent> = serde_json::from_slice(&request.body).unwrap();
        assert!(batch.len() <= 100, "batch exceeded max size: {}", batch.len());
        assert!(!batch.is_empty(), "empty batch shipped");
        events.extend(batch);
    }

    assert_eq!(events.len(), 250, "all events delivered exactly once");
    for (index, event) in events.iter().enumerate() {
        assert_eq!(
            event.sequence_number, index as u64,
            "sequence gap at index {index}"
        );
    }
}
